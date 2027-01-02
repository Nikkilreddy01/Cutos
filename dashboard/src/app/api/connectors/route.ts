import fs from "fs";
import path from "path";
import crypto from "crypto";
import { NextRequest, NextResponse } from "next/server";
import { emitAuditEvent } from "@/lib/audit";
import { requireRole } from "@/lib/auth";
import { getStateStore, stateKey } from "@/lib/state-store";
import {
  DEFAULT_SYSLOG_SINK,
  renderSyslogSinkYaml,
  validateSyslogSink,
  type SyslogSinkConfig,
} from "@/lib/syslog-sink";

export const dynamic = "force-dynamic";

const SYSLOG_KEY = "vector_syslog_sink_v1";
const DRAFTS_KEY = "connector_onboarding_drafts_v1";
const TTL = 86_400 * 365;

interface ConnectorEntry {
  id: string;
  name: string;
  category: string;
  target_topic: string;
  format: string;
  auth_method: string;
  collector?: string;
  default_tactics?: string[];
}

interface OnboardingDraft {
  id: string;
  connector_id: string;
  label: string;
  source_hint: string;
  status: "draft" | "needs_deployment_creds";
  created_by: string;
  created_at: string;
}

function repoRoot(): string {
  const candidates = [process.cwd(), path.resolve(process.cwd(), "..")];
  for (const dir of candidates) {
    if (fs.existsSync(path.join(dir, "connectors", "catalog.json"))) return dir;
  }
  return process.cwd();
}

function loadCatalog(): ConnectorEntry[] {
  try {
    const raw = fs.readFileSync(path.join(repoRoot(), "connectors", "catalog.json"), "utf8");
    const parsed = JSON.parse(raw) as { connectors?: ConnectorEntry[] };
    return Array.isArray(parsed.connectors) ? parsed.connectors : [];
  } catch {
    return [];
  }
}

function extractVectorSections(): Array<{ section: string; name: string; preview: string }> {
  try {
    const text = fs.readFileSync(path.join(repoRoot(), "vector", "vector.yaml"), "utf8");
    const lines = text.split("\n");
    const items: Array<{ section: string; name: string; preview: string }> = [];
    let currentSection = "";
    for (let i = 0; i < lines.length; i++) {
      const topMatch = /^(sources|transforms|sinks):$/.exec(lines[i]);
      if (topMatch) {
        currentSection = topMatch[1];
        continue;
      }
      if (!currentSection) continue;
      const itemMatch = /^  ([a-zA-Z0-9_]+):$/.exec(lines[i]);
      if (itemMatch) {
        const preview = lines.slice(i, Math.min(i + 12, lines.length)).join("\n");
        items.push({ section: currentSection, name: itemMatch[1], preview });
      }
    }
    return items;
  } catch {
    return [];
  }
}

async function readJson<T>(key: string, fallback: T): Promise<T> {
  try {
    const raw = await getStateStore().get(stateKey("cache", key));
    return raw ? (JSON.parse(raw) as T) : fallback;
  } catch {
    return fallback;
  }
}

export async function GET() {
  const auth = await requireRole("auditor");
  if (auth instanceof NextResponse) return auth;

  const [syslogSink, drafts] = await Promise.all([
    readJson<SyslogSinkConfig>(SYSLOG_KEY, DEFAULT_SYSLOG_SINK),
    readJson<OnboardingDraft[]>(DRAFTS_KEY, []),
  ]);

  return NextResponse.json({
    catalog: loadCatalog(),
    drafts,
    decoders: extractVectorSections(),
    syslog_sink: syslogSink,
    syslog_yaml: renderSyslogSinkYaml(syslogSink),
  });
}

export async function POST(req: NextRequest) {
  const auth = await requireRole("analyst");
  if (auth instanceof NextResponse) return auth;
  const body = await req.json();

  if (body?.action === "save_syslog_sink") {
    try {
      const cfg = validateSyslogSink(body?.config || {});
      await getStateStore().set(stateKey("cache", SYSLOG_KEY), JSON.stringify(cfg), TTL);
      emitAuditEvent({
        actor: auth.sub,
        role: auth.role,
        action: "vector.syslog_sink.update",
        target: `${cfg.host}:${cfg.port}`,
        outcome: "executed",
        metadata: { enabled: cfg.enabled, protocol: cfg.protocol },
      });
      return NextResponse.json({
        syslog_sink: cfg,
        syslog_yaml: renderSyslogSinkYaml(cfg),
        applied_to_vector: false,
      });
    } catch (err) {
      return NextResponse.json({ error: err instanceof Error ? err.message : "Invalid syslog config" }, { status: 400 });
    }
  }

  if (body?.action === "onboard_draft") {
    const connectorId = typeof body?.connector_id === "string" ? body.connector_id.trim() : "";
    const label = typeof body?.label === "string" ? body.label.trim().slice(0, 120) : "";
    const sourceHint = typeof body?.source_hint === "string" ? body.source_hint.trim().slice(0, 200) : "";
    const catalog = loadCatalog();
    const spec = catalog.find((c) => c.id === connectorId);
    if (!spec || !label) {
      return NextResponse.json({ error: "Valid connector_id and label required" }, { status: 400 });
    }
    const drafts = await readJson<OnboardingDraft[]>(DRAFTS_KEY, []);
    const draft: OnboardingDraft = {
      id: `conn-${crypto.randomBytes(4).toString("hex")}`,
      connector_id: spec.id,
      label,
      source_hint: sourceHint,
      status: "needs_deployment_creds",
      created_by: auth.sub,
      created_at: new Date().toISOString(),
    };
    drafts.unshift(draft);
    await getStateStore().set(stateKey("cache", DRAFTS_KEY), JSON.stringify(drafts.slice(0, 100)), TTL);
    emitAuditEvent({
      actor: auth.sub,
      role: auth.role,
      action: "connectors.draft.create",
      target: draft.id,
      outcome: "executed",
      metadata: { connector_id: spec.id },
    });
    return NextResponse.json({ draft }, { status: 201 });
  }

  return NextResponse.json({ error: "Unsupported action" }, { status: 400 });
}
