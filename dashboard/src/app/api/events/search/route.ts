import { relatedSecurityEvents } from "@/lib/semantic";
import { requireRole } from "@/lib/auth";
import { NextRequest, NextResponse } from "next/server";
import { queryClickHouse } from "@/lib/clickhouse";
import { cached } from "@/lib/cache";
import { checkRateLimit } from "@/lib/rate-limit";
import { log } from "@/lib/logger";

export const dynamic = "force-dynamic";

/** Explicit columns per table — prevents schema breakage and data over-exposure */
const TABLE_COLUMNS: Record<string, string> = {
  raw_logs:
    "toString(event_id) AS event_id, timestamp, level, source AS log_source, message AS raw, user_id, toString(ip_address) AS ip_address, request_id",
  security_events:
    "toString(event_id) AS event_id, timestamp, severity, category, source AS log_source, description AS raw, hostname, user_id, mitre_tactic, mitre_technique",
  process_events:
    "toString(event_id) AS event_id, timestamp, hostname, pid, ppid, binary_path, arguments AS raw, container_id, is_suspicious",
  network_events:
    "toString(event_id) AS event_id, timestamp, hostname, IPv4NumToString(src_ip) AS src_ip, src_port, IPv4NumToString(dst_ip) AS dst_ip, dst_port, protocol, direction, bytes_sent, bytes_received, dns_query",
};

const ALLOWED_TABLES = new Set(Object.keys(TABLE_COLUMNS));
/** Tables that have a `severity` column — only apply severity filters to these */
const SEVERITY_TABLES = new Set(["security_events"]);
const MAX_LIMIT = 200;
const MAX_OFFSET = 100_000; // Prevent excessive OFFSET scans
const RATE_LIMIT = { maxTokens: 30, refillRate: 2 };

export async function GET(req: NextRequest) {
  const access = await requireRole("auditor");
  if (access instanceof Response) return access;
  const limited = await checkRateLimit(access.sub, RATE_LIMIT, "/api/events/search");
  if (limited) return limited;

  const { searchParams } = req.nextUrl;
  const query = searchParams.get("q") || "";
  const table = searchParams.get("table") || "raw_logs";
  const limit = Math.min(Math.max(1, Number(searchParams.get("limit") || 50) || 50), MAX_LIMIT);
  const offset = Math.min(Math.max(0, Number(searchParams.get("offset") || 0) || 0), MAX_OFFSET);
  const severity = searchParams.get("severity");
  const timeFrom = searchParams.get("from");
  const timeTo = searchParams.get("to");

  if (!ALLOWED_TABLES.has(table)) {
    return NextResponse.json({ error: "Invalid table parameter" }, { status: 400 });
  }

  const token = searchParams.get("mode") === "token";
  if (token && !/^[A-Za-z0-9]{1,128}$/.test(query)) {
    return NextResponse.json({ error: "Supply one ASCII alphanumeric token" }, { status: 400 });
  }
  const hybrid = searchParams.get("mode") === "hybrid";
  if (hybrid && (!query.trim() || query.length > 2000 || table !== "security_events" ||
      severity || timeFrom || timeTo || offset || !Number.isInteger(limit))) {
    return NextResponse.json({ error: "Hybrid search requires an unfiltered first page of security_events and a query" }, { status: 400 });
  }

  const safeTable = table;
  const columns = TABLE_COLUMNS[safeTable];

  try {
    const conditions: string[] = [];
    const params: Record<string, string | number> = {};
    if (token) {
      const indexed: Record<string, string> = { raw_logs: "message", security_events: "description",
        process_events: "binary_path", network_events: "dns_query" };
      conditions.push(`hasToken(${indexed[safeTable]}, {q:String})`);
      params.q = query;
    } else if (query) {
      // Concatenated substring searches cannot use a single-column token index.
      const searchCols: Record<string, string> = {
        raw_logs: "concat(source, ' ', message, ' ', user_id)",
        security_events: "concat(source, ' ', description, ' ', hostname, ' ', user_id, ' ', category, ' ', mitre_tactic, ' ', mitre_technique)",
        process_events: "concat(hostname, ' ', binary_path, ' ', arguments, ' ', container_id)",
        network_events: "concat(hostname, ' ', protocol, ' ', dns_query, ' ', direction)",
      };
      const haystack = searchCols[safeTable] ?? "source";
      conditions.push(`${haystack} ilike {q:String}`);
      params.q = `%${query}%`;
    }
    // Only apply severity filter to tables that actually have the column
    if (severity && SEVERITY_TABLES.has(safeTable)) {
      const sev = Math.max(0, Math.min(4, Math.floor(Number(severity)) || 0));
      conditions.push(`severity >= {sev:UInt8}`);
      params.sev = sev;
    }
    if (timeFrom) {
      conditions.push(`timestamp >= parseDateTimeBestEffort({timeFrom:String})`);
      params.timeFrom = timeFrom;
    }
    if (timeTo) {
      conditions.push(`timestamp <= parseDateTimeBestEffort({timeTo:String})`);
      params.timeTo = timeTo;
    }

    const where = conditions.length > 0 ? `WHERE ${conditions.join(" AND ")}` : "";

    // Cache search results for 5s keyed by full query fingerprint
    const cacheKey = `events:search:${safeTable}:${where}:${JSON.stringify(params)}:${limit}:${offset}`;
    const lexical = cached(cacheKey, 5_000, async () => {
      const [data, total] = await Promise.all([
        queryClickHouse(
          `SELECT ${columns}
           FROM clif_logs.${safeTable}
           ${where}
           ORDER BY timestamp DESC
           LIMIT {lim:UInt32} OFFSET {off:UInt32}`,
          { ...params, lim: limit, off: offset }
        ),
        queryClickHouse<{ cnt: string }>(
          `SELECT count() AS cnt
           FROM clif_logs.${safeTable}
           ${where}`,
          params
        ),
      ]);
      return {
        data: data.data,
        total: Number(total.data[0]?.cnt ?? 0),
        limit,
        offset,
      };
    });

    if (!hybrid) return NextResponse.json(await lexical);
    const [result, semantic] = await Promise.all([
      lexical, relatedSecurityEvents(query, Math.min(limit, 20)),
    ]);
    return NextResponse.json({ ...result, semantic });
  } catch (err) {
    log.error("Event search failed", { table: safeTable, error: err instanceof Error ? err.message : "unknown", component: "api/events/search" });
    return NextResponse.json(
      { error: "Search failed" },
      { status: 500 }
    );
  }
}
