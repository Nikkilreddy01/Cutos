import { NextRequest, NextResponse } from "next/server";
import { requireRole } from "@/lib/auth";
import { listBlocks, respond } from "@/lib/containment";

export const dynamic = "force-dynamic";

export async function POST(req: NextRequest) {
  const session = await requireRole("analyst");
  if (session instanceof Response) return session;
  const body = await req.json().catch(() => null);
  if (!body)
    return NextResponse.json({ error: "Invalid request" }, { status: 400 });
  try {
    const result = await respond("user", body, session);
    return NextResponse.json(result, {
      status:
        result.mode === "invalid"
          ? 400
          : result.mode === "denied"
            ? 403
            : result.mode === "failed"
              ? 502
              : 200,
    });
  } catch {
    return NextResponse.json(
      { error: "Approval store unavailable" },
      { status: 503 },
    );
  }
}

export async function GET() {
  const session = await requireRole("auditor");
  if (session instanceof Response) return session;
  try {
    return NextResponse.json(await listBlocks("user"));
  } catch {
    return NextResponse.json(
      { error: "Response adapter unavailable" },
      { status: 503 },
    );
  }
}
