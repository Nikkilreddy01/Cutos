import { NextRequest, NextResponse } from "next/server";
import { emitAuditEvent } from "@/lib/audit";
import { requireRole } from "@/lib/auth";
import { queryClickHouse } from "@/lib/clickhouse";
import { getStateStore, stateKey } from "@/lib/state-store";

export const dynamic = "force-dynamic";

interface RetentionPolicy {
  table: string;
  hot_days: number;
  cold_days: number;
  codec: "LZ4" | "ZSTD(3)" | "ZSTD(6)";
  updated_by: string;
  updated_at: string;
}

interface BackupStatusRecord {
  last_backup_at: string | null;
  last_backup_size_mb: number | null;
  last_restore_drill_at: string | null;
  last_restore_verified: boolean;
  notes: string;
}

const POLICIES_KEY = "storage_retention_policies_v1";
const BACKUP_KEY = "storage_backup_status_v1";
const ALLOWED_TABLES = new Set(["raw_logs", "security_events", "process_events", "network_events", "triage_scores", "hunter_investigations", "verifier_results"]);
const ALLOWED_CODECS = new Set<RetentionPolicy["codec"]>(["LZ4", "ZSTD(3)", "ZSTD(6)"]);
const TTL = 86_400 * 365;
const DEFAULT_USD_PER_GB_MONTH = 0.023;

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

  const [policies, backupStatus] = await Promise.all([
    readJson<RetentionPolicy[]>(POLICIES_KEY, []),
    readJson<BackupStatusRecord>(BACKUP_KEY, {
      last_backup_at: null,
      last_backup_size_mb: null,
      last_restore_drill_at: null,
      last_restore_verified: false,
      notes: "No verified backup drill recorded yet. Schedule scripts/ops/backup_clickhouse.py in production.",
    }),
  ]);

  let available = false;
  let tables: Array<Record<string, unknown>> = [];
  let disks: Array<Record<string, unknown>> = [];
  let merges: Array<Record<string, unknown>> = [];
  let partitions: Array<Record<string, unknown>> = [];
  let error: string | null = null;

  try {
    const [tblRes, diskRes, mergeRes, partRes] = await Promise.all([
      queryClickHouse<Record<string, unknown>>(
        `SELECT name, engine, total_rows, total_bytes, formatReadableSize(total_bytes) AS size_human
         FROM system.tables WHERE database = 'clif_logs' ORDER BY total_bytes DESC LIMIT 50`,
      ),
      queryClickHouse<Record<string, unknown>>(
        `SELECT name, path, free_space, total_space, keep_free_space FROM system.disks LIMIT 20`,
      ),
      queryClickHouse<Record<string, unknown>>(
        `SELECT table, elapsed, progress, num_parts, total_size_bytes_compressed FROM system.merges WHERE database = 'clif_logs' LIMIT 20`,
      ),
      queryClickHouse<Record<string, unknown>>(
        `SELECT table, partition, count() AS active_parts, sum(rows) AS rows,
                sum(data_compressed_bytes) AS compressed_bytes,
                sum(data_uncompressed_bytes) AS uncompressed_bytes
         FROM system.parts WHERE active AND database = 'clif_logs'
         GROUP BY table, partition ORDER BY compressed_bytes DESC LIMIT 50`,
      ),
    ]);
    available = true;
    tables = tblRes.data;
    disks = diskRes.data;
    merges = mergeRes.data;
    partitions = partRes.data;
  } catch (err) {
    error = err instanceof Error ? err.message.slice(0, 160) : "ClickHouse unavailable";
  }

  const totalCompressedBytes = partitions.reduce((acc, p) => acc + Number(p.compressed_bytes || 0), 0);
  const totalUncompressedBytes = partitions.reduce((acc, p) => acc + Number(p.uncompressed_bytes || 0), 0);
  const compressionRatio = totalCompressedBytes > 0 ? Number((totalUncompressedBytes / totalCompressedBytes).toFixed(2)) : null;
  const estMonthlyUsd = Number(((totalCompressedBytes / 1e9) * DEFAULT_USD_PER_GB_MONTH).toFixed(4));

  return NextResponse.json({
    available,
    error,
    tables,
    disks,
    merges,
    partitions,
    metering: {
      tenant_id: auth.tenant || "default",
      compressed_gb: Number((totalCompressedBytes / 1e9).toFixed(4)),
      uncompressed_gb: Number((totalUncompressedBytes / 1e9).toFixed(4)),
      compression_ratio: compressionRatio,
      usd_per_gb_month: DEFAULT_USD_PER_GB_MONTH,
      estimated_monthly_storage_usd: estMonthlyUsd,
    },
    retention_policies: policies,
    backup_status: backupStatus,
  });
}

export async function POST(req: NextRequest) {
  const auth = await requireRole("admin");
  if (auth instanceof NextResponse) return auth;
  const body = await req.json();

  if (body?.action === "save_retention") {
    const table = typeof body?.table === "string" ? body.table.trim() : "";
    const hotDays = Math.floor(Number(body?.hot_days));
    const coldDays = Math.floor(Number(body?.cold_days));
    const codec = ALLOWED_CODECS.has(body?.codec) ? (body.codec as RetentionPolicy["codec"]) : "ZSTD(3)";
    if (!ALLOWED_TABLES.has(table)) {
      return NextResponse.json({ error: "Unsupported table" }, { status: 400 });
    }
    if (!Number.isInteger(hotDays) || hotDays < 1 || hotDays > 3650 || !Number.isInteger(coldDays) || coldDays < hotDays || coldDays > 3650) {
      return NextResponse.json({ error: "hot_days must be 1..3650 and cold_days >= hot_days" }, { status: 400 });
    }
    const existing = await readJson<RetentionPolicy[]>(POLICIES_KEY, []);
    const policy: RetentionPolicy = {
      table,
      hot_days: hotDays,
      cold_days: coldDays,
      codec,
      updated_by: auth.sub,
      updated_at: new Date().toISOString(),
    };
    const next = [policy, ...existing.filter((p) => p.table !== table)];
    await getStateStore().set(stateKey("cache", POLICIES_KEY), JSON.stringify(next), TTL);
    const previewDdl = `ALTER TABLE clif_logs.${table} MODIFY TTL timestamp + INTERVAL ${hotDays} DAY TO VOLUME 'cold', timestamp + INTERVAL ${coldDays} DAY DELETE;`;
    emitAuditEvent({
      actor: auth.sub,
      role: auth.role,
      action: "storage.retention.plan",
      target: table,
      outcome: "executed",
      metadata: { hot_days: hotDays, cold_days: coldDays, codec },
    });
    return NextResponse.json({ policy, preview_ddl: previewDdl, applied_to_cluster: false });
  }

  if (body?.action === "record_backup_drill") {
    const status: BackupStatusRecord = {
      last_backup_at: typeof body?.last_backup_at === "string" ? body.last_backup_at.slice(0, 64) : new Date().toISOString(),
      last_backup_size_mb: Number.isFinite(Number(body?.last_backup_size_mb)) ? Number(body.last_backup_size_mb) : null,
      last_restore_drill_at: typeof body?.last_restore_drill_at === "string" ? body.last_restore_drill_at.slice(0, 64) : null,
      last_restore_verified: Boolean(body?.last_restore_verified),
      notes: typeof body?.notes === "string" ? body.notes.trim().slice(0, 300) : "",
    };
    await getStateStore().set(stateKey("cache", BACKUP_KEY), JSON.stringify(status), TTL);
    emitAuditEvent({
      actor: auth.sub,
      role: auth.role,
      action: "storage.backup_drill.record",
      target: "clickhouse",
      outcome: "executed",
    });
    return NextResponse.json({ backup_status: status });
  }

  return NextResponse.json({ error: "Unsupported action" }, { status: 400 });
}
