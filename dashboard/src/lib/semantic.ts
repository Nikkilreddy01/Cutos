const tables = new Set(["log_embeddings", "threat_intel", "historical_incidents"]);

export function validSearch(query: unknown, table: unknown, limit: unknown) {
  return typeof query === "string" && query.trim().length > 0 && query.length <= 2000 &&
    typeof table === "string" && tables.has(table) &&
    typeof limit === "number" && Number.isInteger(limit) && limit >= 1 && limit <= 100;
}

// Only use a Lance service dedicated to this deployment's tenant.
export async function relatedSecurityEvents(query: string, limit: number) {
  const url = process.env.LANCEDB_URL || "http://localhost:8100";
  try {
    const response = await fetch(`${url}/search`, {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ query, table: "historical_incidents", limit }),
      signal: AbortSignal.timeout(2500), cache: "no-store",
    });
    if (!response.ok) throw new Error();
    const { results } = await response.json();
    if (!Array.isArray(results)) throw new Error();
    return { available: true, results: results.slice(0, limit) };
  } catch {
    return { available: false, results: [] };
  }
}
