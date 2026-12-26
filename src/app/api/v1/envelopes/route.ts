import { sendFromIntegration } from "@/lib/integration";

export function POST(request: Request) {
  return sendFromIntegration(request);
}
