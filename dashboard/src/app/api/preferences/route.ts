import { NextRequest, NextResponse } from "next/server";
import { emitAuditEvent } from "@/lib/audit";
import { requireRole } from "@/lib/auth";
import { getStateStore, stateKey } from "@/lib/state-store";

export const dynamic = "force-dynamic";

export interface UserNotificationPreferences {
  user: string;
  min_severity: "low" | "medium" | "high" | "critical";
  channels: Array<"in_app" | "email" | "slack" | "teams" | "pagerduty">;
  quiet_hours_enabled: boolean;
  quiet_start_utc: string;
  quiet_end_utc: string;
  digest_frequency: "instant" | "hourly" | "daily";
  updated_at: string;
}

const VALID_SEV = new Set(["low", "medium", "high", "critical"]);
const VALID_CH = new Set(["in_app", "email", "slack", "teams", "pagerduty"]);
const VALID_DIGEST = new Set(["instant", "hourly", "daily"]);
const HHMM = /^([01]\d|2[0-3]):[0-5]\d$/;
const TTL = 86_400 * 365;

function prefKey(sub: string): string {
  return stateKey("cache", `user_notif_prefs_v1:${sub.toLowerCase().replace(/[^a-z0-9@._-]/g, "_")}`);
}

function defaultPrefs(user: string): UserNotificationPreferences {
  return {
    user,
    min_severity: "high",
    channels: ["in_app", "email"],
    quiet_hours_enabled: false,
    quiet_start_utc: "22:00",
    quiet_end_utc: "06:00",
    digest_frequency: "instant",
    updated_at: new Date().toISOString(),
  };
}

export async function GET() {
  const auth = await requireRole("read_only");
  if (auth instanceof NextResponse) return auth;
  try {
    const raw = await getStateStore().get(prefKey(auth.sub));
    return NextResponse.json({ preferences: raw ? JSON.parse(raw) : defaultPrefs(auth.sub) });
  } catch {
    return NextResponse.json({ preferences: defaultPrefs(auth.sub) });
  }
}

export async function PUT(req: NextRequest) {
  const auth = await requireRole("read_only");
  if (auth instanceof NextResponse) return auth;
  const body = await req.json();

  const minSeverity = VALID_SEV.has(body?.min_severity) ? body.min_severity : "high";
  const channels = Array.isArray(body?.channels)
    ? Array.from(new Set(body.channels.map(String).filter((c: string) => VALID_CH.has(c))))
    : ["in_app"];
  const quietStart = typeof body?.quiet_start_utc === "string" && HHMM.test(body.quiet_start_utc)
    ? body.quiet_start_utc
    : "22:00";
  const quietEnd = typeof body?.quiet_end_utc === "string" && HHMM.test(body.quiet_end_utc)
    ? body.quiet_end_utc
    : "06:00";
  const digest = VALID_DIGEST.has(body?.digest_frequency) ? body.digest_frequency : "instant";

  const prefs: UserNotificationPreferences = {
    user: auth.sub,
    min_severity: minSeverity,
    channels: (channels.length ? channels : ["in_app"]) as UserNotificationPreferences["channels"],
    quiet_hours_enabled: Boolean(body?.quiet_hours_enabled),
    quiet_start_utc: quietStart,
    quiet_end_utc: quietEnd,
    digest_frequency: digest,
    updated_at: new Date().toISOString(),
  };

  await getStateStore().set(prefKey(auth.sub), JSON.stringify(prefs), TTL);
  emitAuditEvent({
    actor: auth.sub,
    role: auth.role,
    action: "preferences.notifications.update",
    target: auth.sub,
    outcome: "executed",
  });
  return NextResponse.json({ preferences: prefs });
}
