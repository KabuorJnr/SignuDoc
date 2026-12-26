import { createHash, timingSafeEqual } from "node:crypto";

import { z, ZodError } from "zod";

import { getDb, type DbPool } from "./db/connection.ts";
import { createDownloadResponse } from "./download-response.ts";
import { DownloadAccessError, getSenderEnvelopeDownload } from "./downloads.ts";
import {
  createDraftEnvelope,
  deleteDraftEnvelope,
  EnvelopeMutationError,
  replaceDraftEnvelopeFields,
  replaceDraftEnvelopeSigners,
  sendDraftEnvelope,
  voidSentEnvelope,
} from "./envelopes.ts";
import { envelopeTitleSchema } from "./schemas/common.ts";
import {
  downloadRequestSchema,
  sendEnvelopeOptionsSchema,
} from "./schemas/envelope.ts";
import { fieldPlacementSchema } from "./schemas/field.ts";
import { signerListSchema } from "./schemas/signer.ts";
import { logRouteError, logSecurityEvent } from "./security/logging.ts";
import { consumeRateLimit } from "./security/rate-limit.ts";
import {
  getClientIpAddress,
  getRequestPathname,
  getRequestUserAgent,
} from "./security/request.ts";
import { DocumentImportError } from "./services/document-import.ts";
import { readEnv, type EnvSource } from "./utils/env.ts";

// The way in for another system: it sends a PDF with its signers and fields
// in one request, asks how it is going, and fetches the signed copy. See
// "Connecting another system" in docs/self-hosting.md.
//
// Off until INTEGRATION_API_KEY and INTEGRATION_SENDER_EMAIL are both set.
// Everything it does, it does as that one sender, through the same functions
// as the pages, so it can reach only that account's envelopes and is held to
// every rule a person is.

const MIN_KEY_LENGTH = 32;

type Sender = { email: string; id: string; name: string };
type Handled = { database?: DbPool; env?: EnvSource };

const headers = { "cache-control": "private, no-store" };

function refuse(error: string, status: number) {
  return Response.json({ error }, { headers, status });
}

function sameKey(presented: string, expected: string): boolean {
  // Hashed first, so both sides have the length timingSafeEqual needs.
  const digest = (value: string) => createHash("sha256").update(value).digest();

  return timingSafeEqual(digest(presented), digest(expected));
}

async function findSender(
  request: Request,
  env: EnvSource,
  database: DbPool,
): Promise<Response | Sender> {
  const key = readEnv(env, "INTEGRATION_API_KEY");
  const email = readEnv(env, "INTEGRATION_SENDER_EMAIL");

  if (!key || !email) {
    return refuse("Not found.", 404);
  }

  if (key.length < MIN_KEY_LENGTH) {
    console.error(
      `[integration] INTEGRATION_API_KEY is too short to be safe: use at least ${String(MIN_KEY_LENGTH)} characters.`,
    );
    return refuse("Not found.", 404);
  }

  const presented = /^Bearer (\S+)$/.exec(
    request.headers.get("authorization") ?? "",
  )?.[1];

  if (!presented || !sameKey(presented, key)) {
    logSecurityEvent("warn", {
      category: "integration_key_refused",
      ipAddress: getClientIpAddress(request.headers),
      message: "Refused an integration request without the right key.",
      path: getRequestPathname(request),
      userId: null,
    });
    return refuse("Unauthorized.", 401);
  }

  const found = await database.query<Sender>(
    `
      SELECT id, name, email
      FROM public."user"
      WHERE lower(email) = lower($1)
        AND "emailVerified" = true
    `,
    [email],
  );

  return (
    found.rows[0] ??
    refuse(
      "INTEGRATION_SENDER_EMAIL is not a verified account on this install.",
      503,
    )
  );
}

function answerError(error: unknown, request: Request, sender: Sender) {
  if (error instanceof ZodError) {
    const issue = error.issues[0];

    return refuse(
      issue ? `${issue.path.join(".")}: ${issue.message}` : "Invalid request.",
      400,
    );
  }

  if (error instanceof DocumentImportError) {
    return refuse(error.message, 400);
  }

  if (
    error instanceof EnvelopeMutationError ||
    error instanceof DownloadAccessError
  ) {
    return refuse(error.message, error.statusCode);
  }

  logRouteError(error, {
    category: "integration_failure",
    ipAddress: getClientIpAddress(request.headers),
    message: "Unexpected failure while answering an integration request.",
    path: getRequestPathname(request),
    userId: sender.id,
  });

  return refuse("Something went wrong. Please try again.", 500);
}

const sendRequestSchema = z.object({
  title: envelopeTitleSchema,
  // In the order they sign.
  signers: signerListSchema,
  // As on the prepare page, except that a field names its signer by email.
  fields: z
    .array(z.object({ signerEmail: z.string().trim().min(1) }).loose())
    .min(1)
    .max(200),
  options: sendEnvelopeOptionsSchema.default({}),
  // The same confirmation a person ticks before sending.
  permittedUseConfirmed: z.literal(true),
});

/** POST /api/v1/envelopes: multipart, `file` (the PDF) and `request` (JSON). */
export async function sendFromIntegration(
  request: Request,
  { database = getDb(), env = process.env }: Handled = {},
): Promise<Response> {
  const sender = await findSender(request, env, database);

  if (sender instanceof Response) {
    return sender;
  }

  const allowed = await consumeRateLimit(
    { key: `integration-send:${sender.id}`, limit: 60, windowMs: 3_600_000 },
    { database },
  );

  if (!allowed.allowed) {
    const refused = refuse("Too many requests. Please try again soon.", 429);

    refused.headers.set("retry-after", String(allowed.retryAfterSeconds));
    return refused;
  }

  let draftId: string | undefined;

  try {
    const form = await request.formData().catch(() => null);
    const file = form?.get("file");
    const details = form?.get("request");

    if (!(file instanceof File) || typeof details !== "string") {
      return refuse(
        "Send multipart form data with a PDF as file and JSON as request.",
        400,
      );
    }

    const wanted = sendRequestSchema.parse(parseJson(details));
    const draft = await createDraftEnvelope(
      sender.id,
      {
        sourcePdf: {
          body: new Uint8Array(await file.arrayBuffer()),
          contentType: file.type,
          filename: file.name,
        },
        title: wanted.title,
      },
      { database },
    );

    draftId = draft.envelope.id;

    const { signers } = await replaceDraftEnvelopeSigners(
      sender.id,
      draftId,
      { copyRecipients: [], signers: wanted.signers },
      database,
    );
    const idByEmail = new Map(
      signers.map((signer) => [signer.email.toLowerCase(), signer.id]),
    );

    await replaceDraftEnvelopeFields(
      sender.id,
      draftId,
      {
        fields: wanted.fields.map(({ signerEmail, ...field }) =>
          fieldPlacementSchema.parse({
            ...field,
            id: undefined,
            signerId: idByEmail.get(signerEmail.toLowerCase()),
          }),
        ),
      },
      database,
    );
    await sendDraftEnvelope(
      sender.id,
      draftId,
      {
        ...wanted.options,
        ipAddress: getClientIpAddress(request.headers),
        senderEmail: sender.email,
        senderName: sender.name.trim() || sender.email,
        userAgent: getRequestUserAgent(request.headers),
      },
      { database },
    );

    return Response.json(await readStatus(sender.id, draftId, database), {
      headers,
      status: 201,
    });
  } catch (error) {
    // Nothing half-made is left behind. One that did go out is no longer a
    // draft, and is not deleted.
    if (draftId) {
      await deleteDraftEnvelope(sender.id, draftId, { database }).catch(
        () => undefined,
      );
    }

    return answerError(error, request, sender);
  }
}

function parseJson(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
}

type EnvelopeRow = {
  completedAt: number | null;
  expiresAt: number | null;
  status: string;
  title: string;
};
type SignerRow = {
  declineReason: string | null;
  email: string;
  name: string;
  signedAt: number | null;
  status: string;
};

const seconds = (value: number | string | null) =>
  value === null ? null : Number(value);

async function readStatus(userId: string, id: string, database: DbPool) {
  const envelope = (
    await database.query<EnvelopeRow>(
      `
        SELECT title, status, completed_at AS "completedAt", expires_at AS "expiresAt"
        FROM envelopes
        WHERE id = $1 AND user_id = $2
      `,
      [id, userId],
    )
  ).rows[0];

  if (!envelope) {
    return null;
  }

  const signers = await database.query<SignerRow>(
    `
      SELECT name, email, status, signed_at AS "signedAt", decline_reason AS "declineReason"
      FROM signers
      WHERE envelope_id = $1 AND role = 'signer'
      ORDER BY sign_order
    `,
    [id],
  );
  const expiresAt = seconds(envelope.expiresAt);
  const expired =
    envelope.status === "sent" &&
    expiresAt !== null &&
    expiresAt <= Math.floor(Date.now() / 1000);

  return {
    completedAt: seconds(envelope.completedAt),
    expiresAt,
    id,
    signers: signers.rows.map((signer) => ({
      declineReason: signer.declineReason,
      email: signer.email,
      name: signer.name,
      signedAt: seconds(signer.signedAt),
      // "notified" is the one whose turn it is.
      status: signer.status,
    })),
    status: expired ? "expired" : envelope.status,
    title: envelope.title,
  };
}

/** GET /api/v1/envelopes/:id: how it is going. */
export async function statusForIntegration(
  request: Request,
  id: string,
  { database = getDb(), env = process.env }: Handled = {},
): Promise<Response> {
  const sender = await findSender(request, env, database);

  if (sender instanceof Response) {
    return sender;
  }

  try {
    const status = await readStatus(sender.id, id, database);

    return status
      ? Response.json(status, { headers })
      : refuse("Envelope not found.", 404);
  } catch (error) {
    return answerError(error, request, sender);
  }
}

/** GET /api/v1/envelopes/:id/download?type=signed: the finished copy. */
export async function downloadForIntegration(
  request: Request,
  id: string,
  { database = getDb(), env = process.env }: Handled = {},
): Promise<Response> {
  const sender = await findSender(request, env, database);

  if (sender instanceof Response) {
    return sender;
  }

  try {
    const { type } = downloadRequestSchema.parse({
      type: new URL(request.url).searchParams.get("type") ?? "signed",
    });

    return await createDownloadResponse(
      await getSenderEnvelopeDownload(sender.id, id, type, { database }),
    );
  } catch (error) {
    return answerError(error, request, sender);
  }
}

/** POST /api/v1/envelopes/:id/void: calls it back before everyone has signed. */
export async function voidForIntegration(
  request: Request,
  id: string,
  { database = getDb(), env = process.env }: Handled = {},
): Promise<Response> {
  const sender = await findSender(request, env, database);

  if (sender instanceof Response) {
    return sender;
  }

  try {
    const { reason } = z
      .object({ reason: z.string().trim().min(1).max(1000) })
      .parse(await request.json().catch(() => null));

    await voidSentEnvelope(
      sender.id,
      id,
      {
        ipAddress: getClientIpAddress(request.headers),
        reason,
        senderEmail: sender.email,
        senderName: sender.name.trim() || sender.email,
        userAgent: getRequestUserAgent(request.headers),
      },
      { database },
    );

    return Response.json(await readStatus(sender.id, id, database), {
      headers,
    });
  } catch (error) {
    return answerError(error, request, sender);
  }
}
