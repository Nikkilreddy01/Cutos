import { NextRequest, NextResponse } from "next/server";
import { emitAuditEvent } from "@/lib/audit";
import { requireRole } from "@/lib/auth";
import { queryClickHouse } from "@/lib/clickhouse";
import { formatExport, MAX_EXPORT_ROWS, type ExportFormat } from "@/lib/export";
import { checkRateLimit } from "@/lib/rate-limit";

export const dynamic = "force-dynamic";

const TABLE_COLUMNS: Record<string, string> = {
  raw_logs:
    "toString(event_id) AS event_id, timestamp, level, source AS log_source, message AS raw, user_id, toString(ip_address) AS ip_address",
  security_events:
    "toString(event_id) AS event_id, timestamp, severity, category, source AS log_source, description AS raw, hostname, user_id, mitre_tactic, mitre_technique",
  process_events:
    "toString(event_id) AS event_id, timestamp, hostname, pid, ppid, binary_path, arguments AS raw, container_id, is_suspicious",
  network_events:
    "toString(event_id) AS event_id, timestamp, hostname, IPv4NumToString(src_ip) AS src_ip, src_port, IPv4NumToString(dst_ip) AS dst_ip, dst_port, protocol, direction, bytes_sent, bytes_received, dns_query",
};

const VALID_FORMATS = new Set<ExportFormat>(["csv", "json", "ndjson"]);
const RATE_LIMIT = { maxTokens: 6, refillRate: 0.2 };

export async function GET(req: NextRequest) {
  const access = await requireRole("auditor");
  if (access instanceof NextResponse) return access;

  const limited = await checkRateLimit(access.sub, RATE_LIMIT, "/api/events/export");
  if (limited) return limited;

  const { searchParams } = req.nextUrl;
  const table = searchParams.get("table") || "security_events";
  const format = (searchParams.get("format") || "csv") as ExportFormat;
  const query = (searchParams.get("q") || "").slice(0, 500);
  const limitRaw = Number(searchParams.get("limit") || 500);
  const limit = Math.min(Math.max(1, Number.isFinite(limitRaw) ? Math.floor(limitRaw) : 500), MAX_EXPORT_ROWS);

  if (!Object.prototype.hasOwnProperty.call(TABLE_COLUMNS, table)) {
    return NextResponse.json({ error: "Invalid table parameter" }, { status: 400 });
  }
  if (!VALID_FORMATS.has(format)) {
    return NextResponse.json({ error: "Invalid format; use csv, json, or ndjson" }, { status: 400 });
  }

  const columns = TABLE_COLUMNS[table];
  const conditions: string[] = [];
  const params: Record<string, string | number> = { lim: limit };

  if (query.trim()) {
    const searchCols: Record<string, string> = {
      raw_logs: "concat(source, ' ', message, ' ', user_id)",
      security_events: "concat(source, ' ', description, ' ', hostname, ' ', user_id, ' ', category, ' ', mitre_technique)",
      process_events: "concat(hostname, ' ', binary_path, ' ', arguments, ' ', container_id)",
      network_events: "concat(hostname, ' ', protocol, ' ', dns_query, ' ', direction)",
    };
    conditions.push(`${searchCols[table]} ilike {q:String}`);
    params.q = `%${query}%`;
  }

  const where = conditions.length > 0 ? `WHERE ${conditions.join(" AND ")}` : "";

  try {
    const result = await queryClickHouse<Record<string, unknown>>(
      `SELECT ${columns} FROM clif_logs.${table} ${where} ORDER BY timestamp DESC LIMIT {lim:UInt32}`,
      params,
    );
    const formatted = formatExport(result.data, format);

    emitAuditEvent({
      actor: access.sub,
      role: access.role,
      action: "events.export",
      target: table,
      outcome: "executed",
      metadata: { format, rows: Math.min(result.data.length, MAX_EXPORT_ROWS), filtered: Boolean(query.trim()) },
    });

    const filename = `cutos-${table}-${new Date().toISOString().slice(0, 10)}.${formatted.extension}`;
    return new NextResponse(formatted.body, {
      status: 200,
      headers: {
        "Content-Type": formatted.contentType,
        "Content-Disposition": `attachment; filename="${filename}"`,
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
      },
    });
  } catch (err) {
    emitAuditEvent({
      actor: access.sub,
      role: access.role,
      action: "events.export",
      target: table,
      outcome: "failed",
      metadata: { format, reason: err instanceof Error ? err.message.slice(0, 120) : "unknown" },
    });
    return NextResponse.json({ error: "Export failed (ClickHouse unavailable)" }, { status: 503 });
  }
}
