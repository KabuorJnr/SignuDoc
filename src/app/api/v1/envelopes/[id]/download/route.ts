import { downloadForIntegration } from "@/lib/integration";

type Context = { params: Promise<{ id: string }> };

export async function GET(request: Request, context: Context) {
  return downloadForIntegration(request, (await context.params).id);
}
