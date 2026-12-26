import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { mkdtemp, readdir, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { after, before, test } from "node:test";

import { PDFDocument } from "pdf-lib";
import type pg from "pg";

import { openTestDatabase } from "./db/test-database.ts";
import { ELECTRONIC_RECORDS_DISCLOSURE_VERSION } from "./electronic-records-disclosure.ts";
import {
  downloadForIntegration,
  sendFromIntegration,
  statusForIntegration,
  voidForIntegration,
} from "./integration.ts";
import {
  recordSignerConsent,
  submitSigningForToken,
} from "./signing.ts";

// Another system sends a report, two people sign it in turn, and the system
// fetches the finished copy. Against a real Postgres and real files, with
// email captured. Run with `npm run test:db`.

const KEY = "k".repeat(40);
let database: pg.Pool;
let directory: string;
let senderEmail: string;
const users: string[] = [];
const savedEnv = { ...process.env };

async function createUser(verified = true) {
  const id = randomUUID();

  users.push(id);
  await database.query(
    `insert into public."user" (id, name, email, role, "emailVerified") values ($1, 'Calibre', $2, 'user', $3)`,
    [id, `${id}@example.test`, verified],
  );

  return `${id}@example.test`;
}

before(async () => {
  database = await openTestDatabase();
  directory = await mkdtemp(path.join(tmpdir(), "signudoc-integration-"));
  senderEmail = await createUser();
  Object.assign(process.env, {
    APP_URL: "http://localhost:3000",
    DATABASE_URL:
      process.env.E2E_DATABASE_URL ??
      "postgres://signudoc:signudoc@127.0.0.1:5432/signudoc_e2e",
    EMAIL_CAPTURE_DIR: path.join(directory, "outbox"),
    EMAIL_DRIVER: "capture",
    STORAGE_DRIVER: "local",
    STORAGE_LOCAL_DIR: path.join(directory, "files"),
  });
});

after(async () => {
  await database.query(`delete from public."user" where id = any($1)`, [users]);
  await database.end();
  process.env = savedEnv;
  await rm(directory, { force: true, recursive: true });
});

const env = () => ({
  INTEGRATION_API_KEY: KEY,
  INTEGRATION_SENDER_EMAIL: senderEmail,
});
const url = (rest = "") => `http://localhost:3000/api/v1/envelopes${rest}`;
const auth = { authorization: `Bearer ${KEY}` };
const field = (signerEmail: string, type: string, y: number, x = 0.4) => ({
  height: 0.04,
  page: 1,
  signerEmail,
  type,
  width: 0.2,
  x,
  y,
});

async function form(change: Record<string, unknown> = {}) {
  const pdf = await PDFDocument.create();

  pdf.addPage([595, 842]);

  const signers = [
    { email: "grace@example.test", name: "Grace Prepared" },
    { email: "moses@example.test", name: "Moses Checked" },
  ];
  const data = new FormData();

  data.set(
    "file",
    new File([(await pdf.save()).slice().buffer], "report.pdf", {
      type: "application/pdf",
    }),
  );
  data.set(
    "request",
    JSON.stringify({
      fields: signers.flatMap((signer, index) => [
        field(signer.email, "signature", 0.6 + index * 0.1),
        field(signer.email, "date", 0.6 + index * 0.1, 0.7),
      ]),
      options: { expiresInDays: 14, reminderIntervalDays: 3 },
      permittedUseConfirmed: true,
      signers,
      title: "Equipment report, November 2026",
      ...change,
    }),
  );

  return data;
}

const send = async (
  body: FormData,
  headers: Record<string, string> = auth,
  given: Record<string, string | undefined> = env(),
) =>
  sendFromIntegration(new Request(url(), { body, headers, method: "POST" }), {
    database,
    env: given,
  });

async function linkFor(email: string): Promise<string> {
  const outbox = path.join(directory, "outbox");
  const mails = await Promise.all(
    (await readdir(outbox)).map((name) =>
      readFile(path.join(outbox, name), "utf8"),
    ),
  );
  const token = mails
    .filter((mail) => mail.includes(email))
    .map((mail) => /\/sign\/([A-Za-z0-9_-]+)/.exec(mail)?.[1])
    .find(Boolean);

  assert.ok(token, `no signing link was sent to ${email}`);
  return token;
}

async function sign(email: string) {
  const token = await linkFor(email);

  await recordSignerConsent(
    token,
    { accepted: true, disclosureVersion: ELECTRONIC_RECORDS_DISCLOSURE_VERSION },
    { database },
  );

  const { rows } = await database.query<{ id: string; name: string }>(
    `
      select f.id, s.name
      from fields f join signers s on s.id = f.signer_id
      where f.type = 'signature' and s.email = $1 and s.status = 'notified'
      order by s.created_at desc
    `,
    [email],
  );
  const signature = rows[0];

  assert.ok(signature?.id);
  await submitSigningForToken(
    token,
    {
      clientTimezoneOffsetMinutes: -180,
      fields: [
        {
          fieldId: signature.id,
          inputMethod: "typed",
          type: "signature",
          value: signature.name,
        },
      ],
    },
    { database },
  );
}

test("a report goes out, is signed in turn, and comes back sealed", async () => {
  const sent = await send(await form());
  const made = (await sent.json()) as {
    id: string;
    signers: { status: string }[];
    status: string;
  };

  assert.equal(sent.status, 201, JSON.stringify(made));
  assert.equal(made.status, "sent");
  assert.deepEqual(
    made.signers.map((signer) => signer.status),
    ["notified", "pending"],
  );

  const ask = async () =>
    (await (
      await statusForIntegration(
        new Request(url(`/${made.id}`), { headers: auth }),
        made.id,
        { database, env: env() },
      )
    ).json()) as typeof made;
  const fetchCopy = (type = "signed") =>
    downloadForIntegration(
      new Request(url(`/${made.id}/download?type=${type}`), { headers: auth }),
      made.id,
      { database, env: env() },
    );

  assert.notEqual((await fetchCopy()).status, 200);
  await sign("grace@example.test");
  assert.deepEqual(
    (await ask()).signers.map((signer) => signer.status),
    ["signed", "notified"],
  );
  await sign("moses@example.test");
  assert.equal((await ask()).status, "completed");

  const copy = await fetchCopy();
  const body = Buffer.from(await copy.arrayBuffer());

  assert.equal(copy.status, 200);
  assert.equal(body.subarray(0, 5).toString(), "%PDF-");
  assert.ok(body.includes("/ByteRange"), "the copy carries a seal");
  assert.equal((await fetchCopy("evidence")).status, 200);
  assert.equal((await fetchCopy("source")).status, 400);
});

test("it stays shut without the key, and to everyone else's envelopes", async () => {
  assert.equal((await send(await form(), {})).status, 401);
  assert.equal(
    (await send(await form(), { authorization: `Bearer ${KEY}x` })).status,
    401,
  );
  assert.equal((await send(await form(), auth, {})).status, 404);
  assert.equal(
    (
      await send(
        await form(),
        { authorization: "Bearer short" },
        { ...env(), INTEGRATION_API_KEY: "short" },
      )
    ).status,
    404,
  );
  assert.equal(
    (
      await send(await form(), auth, {
        ...env(),
        INTEGRATION_SENDER_EMAIL: await createUser(false),
      })
    ).status,
    503,
  );

  const made = (await (await send(await form())).json()) as { id: string };
  const other = { ...env(), INTEGRATION_SENDER_EMAIL: await createUser() };

  assert.equal(
    (
      await statusForIntegration(new Request(url(), { headers: auth }), made.id, {
        database,
        env: other,
      })
    ).status,
    404,
  );
  assert.equal(
    (
      await downloadForIntegration(
        new Request(url(), { headers: auth }),
        made.id,
        { database, env: other },
      )
    ).status,
    404,
  );
});

test("a request that can't go out leaves no draft behind", async () => {
  const count = async () =>
    Number(
      (
        await database.query<{ n: string }>(
          `select count(*) as n from envelopes where status = 'draft' and user_id = $1`,
          [users[0]],
        )
      ).rows[0]?.n,
    );

  for (const change of [
    { fields: [field("nobody@example.test", "signature", 0.5)] },
    { fields: [field("grace@example.test", "signature", 0.5)] }, // Moses has nothing to sign
    { permittedUseConfirmed: false },
    { signers: [] },
    { fields: [{ ...field("grace@example.test", "signature", 0.5), page: 9 }] },
  ]) {
    const refused = await send(await form(change));

    assert.equal(refused.status, 400, JSON.stringify(change));
    assert.ok(((await refused.json()) as { error: string }).error);
  }

  assert.equal(await count(), 0);
});

test("one sent by mistake can be called back, once and with a reason", async () => {
  const made = (await (await send(await form())).json()) as { id: string };
  const callBack = (body: unknown) =>
    voidForIntegration(
      new Request(url(`/${made.id}/void`), {
        body: JSON.stringify(body),
        headers: auth,
        method: "POST",
      }),
      made.id,
      { database, env: env() },
    );

  assert.equal((await callBack({})).status, 400);

  const voided = await callBack({ reason: "Wrong email address" });

  assert.equal(voided.status, 200);
  assert.equal(((await voided.json()) as { status: string }).status, "voided");
  assert.equal((await callBack({ reason: "Again" })).status, 409);
});
