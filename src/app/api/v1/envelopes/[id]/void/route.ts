import { voidForIntegration } from "@/lib/integration";

type Context = { params: Promise<{ id: string }> };

export async function POST(request: Request, context: Context) {
  return voidForIntegration(request, (await context.params).id);
}
