/**
 * Safe search-result export formatters (CSV, JSON, NDJSON).
 * Defends against CSV formula injection by prefixing risky cell prefixes with a single quote.
 */

export type ExportFormat = "csv" | "json" | "ndjson";

export const MAX_EXPORT_ROWS = 5_000;

export function neutralizeCsvCell(value: unknown): string {
  const raw = value === null || value === undefined ? "" : typeof value === "object" ? JSON.stringify(value) : String(value);
  const needsPrefix = /^[=+\-@\t\r]/.test(raw);
  const safe = needsPrefix ? `'${raw}` : raw;
  if (/[",\n\r]/.test(safe)) {
    return `"${safe.replaceAll('"', '""')}"`;
  }
  return safe;
}

export function formatExport(rows: Record<string, unknown>[], format: ExportFormat): {
  body: string;
  contentType: string;
  extension: string;
} {
  const bounded = rows.slice(0, MAX_EXPORT_ROWS);

  if (format === "json") {
    return {
      body: JSON.stringify({ count: bounded.length, truncated: rows.length > MAX_EXPORT_ROWS, rows: bounded }, null, 2),
      contentType: "application/json; charset=utf-8",
      extension: "json",
    };
  }

  if (format === "ndjson") {
    return {
      body: bounded.map((row) => JSON.stringify(row)).join("\n") + (bounded.length ? "\n" : ""),
      contentType: "application/x-ndjson; charset=utf-8",
      extension: "ndjson",
    };
  }

  // CSV
  const columnSet = new Set<string>();
  for (const row of bounded) {
    for (const key of Object.keys(row)) columnSet.add(key);
  }
  const columns = Array.from(columnSet);
  if (columns.length === 0) {
    return { body: "", contentType: "text/csv; charset=utf-8", extension: "csv" };
  }
  const lines = [
    columns.map((col) => neutralizeCsvCell(col)).join(","),
    ...bounded.map((row) => columns.map((col) => neutralizeCsvCell(row[col])).join(",")),
  ];
  return {
    body: lines.join("\n") + "\n",
    contentType: "text/csv; charset=utf-8",
    extension: "csv",
  };
}
