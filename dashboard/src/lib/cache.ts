import { createHash } from "node:crypto";
import { getStateStore, MemoryStateStore, stateKey } from "./state-store";

interface CacheEntry<T> {
  value: T;
  freshUntil: number;
  expiresAt: number;
}

const local = new Map<string, CacheEntry<unknown>>();
const inflight = new Map<string, Promise<unknown>>();

function remember(key: string, entry: CacheEntry<unknown>) {
  if (local.size >= 512 && !local.has(key)) local.delete(local.keys().next().value!);
  local.set(key, entry);
}

/** For JSON responses shared by all authorized users in this deployment. */
export async function cached<T>(
  key: string,
  ttlMs: number,
  fn: () => Promise<T>,
  staleMs = 30_000,
): Promise<T> {
  const existing = local.get(key) as CacheEntry<T> | undefined;
  const now = Date.now();
  if (existing && existing.freshUntil > now) return existing.value;

  async function load(): Promise<T> {
    // Avoid storing query strings or search terms in Redis key names.
    const remoteKey = stateKey("cache", createHash("sha256").update(key).digest("hex"));
    let backend;
    try {
      backend = getStateStore();
    } catch {
      // A partially configured deployment must still be able to read data.
      return fn();
    }
    if (!(backend instanceof MemoryStateStore)) {
      const raw = await backend.get(remoteKey).catch(() => null);
      if (raw) {
        try {
          const hit = JSON.parse(raw);
          if (Number.isFinite(hit?.freshUntil) && Number.isFinite(hit.expiresAt) &&
              hit.freshUntil > Date.now() && hit.expiresAt >= hit.freshUntil && "value" in hit) {
            remember(key, hit);
            return hit.value;
          }
        } catch { /* Ignore corrupt entries. */ }
      }
    }
    const value = await fn();
    const freshUntil = Date.now() + ttlMs;
    const entry = { value, freshUntil, expiresAt: freshUntil + staleMs };
    remember(key, entry);
    if (!(backend instanceof MemoryStateStore)) {
      try {
        const raw = JSON.stringify(entry);
        if (Buffer.byteLength(raw) <= 1_048_576) await backend.set(remoteKey, raw, ttlMs / 1000);
      } catch { /* Shared cache is best effort. */ }
    }
    return value;
  }

  let pending = inflight.get(key) as Promise<T> | undefined;
  if (!pending) {
    pending = load().finally(() => inflight.delete(key));
    inflight.set(key, pending);
  }
  if (existing && existing.expiresAt > now) {
    void pending.catch(() => {});
    return existing.value;
  }
  return pending;
}

export function prewarm<T>(key: string, ttlMs: number, fn: () => Promise<T>, staleMs?: number): void {
  void cached(key, ttlMs, fn, staleMs).catch(() => {});
}
