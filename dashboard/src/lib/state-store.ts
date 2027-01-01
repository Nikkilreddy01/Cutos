/**
 * Pluggable async key-value store for sharing cache/rate-limit state across
 * multiple dashboard replicas. Defaults to an in-memory TTL store and can use
 * any Redis-compatible HTTP/REST backend (e.g. Upstash / Valkey proxy) via env.
 */

export interface StateStore {
  get(key: string): Promise<string | null>;
  set(key: string, value: string, ttlSeconds: number): Promise<void>;
  del(key: string): Promise<void>;
  incr(key: string, ttlSeconds: number): Promise<number>;
}

interface MemoryEntry {
  value: string;
  expiresAt: number;
}

export class MemoryStateStore implements StateStore {
  private readonly entries = new Map<string, MemoryEntry>();

  private getFresh(key: string): MemoryEntry | null {
    const entry = this.entries.get(key);
    if (!entry) return null;
    if (entry.expiresAt <= Date.now()) {
      this.entries.delete(key);
      return null;
    }
    return entry;
  }

  async get(key: string): Promise<string | null> {
    return this.getFresh(key)?.value ?? null;
  }

  async set(key: string, value: string, ttlSeconds: number): Promise<void> {
    this.entries.set(key, {
      value,
      expiresAt: Date.now() + Math.max(1, ttlSeconds) * 1000,
    });
  }

  async del(key: string): Promise<void> {
    this.entries.delete(key);
  }

  async incr(key: string, ttlSeconds: number): Promise<number> {
    const existing = this.getFresh(key);
    const next = existing ? Number.parseInt(existing.value, 10) + 1 : 1;
    const expiresAt = existing
      ? existing.expiresAt
      : Date.now() + Math.max(1, ttlSeconds) * 1000;
    this.entries.set(key, { value: String(next), expiresAt });
    return next;
  }
}

export class RestRedisStateStore implements StateStore {
  private readonly baseUrl: string;
  private readonly token: string;

  constructor(baseUrl: string, token: string) {
    this.baseUrl = baseUrl;
    this.token = token;
  }

  private async call(command: unknown[]): Promise<unknown> {
    const resp = await fetch(this.baseUrl, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${this.token}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify(command),
    });
    if (!resp.ok) {
      throw new Error(`State store returned HTTP ${resp.status}`);
    }
    const data = (await resp.json()) as { result?: unknown };
    return data.result;
  }

  async get(key: string): Promise<string | null> {
    const result = await this.call(["GET", key]);
    return typeof result === "string" ? result : null;
  }

  async set(key: string, value: string, ttlSeconds: number): Promise<void> {
    await this.call(["SET", key, value, "EX", Math.max(1, Math.floor(ttlSeconds))]);
  }

  async del(key: string): Promise<void> {
    await this.call(["DEL", key]);
  }

  async incr(key: string, ttlSeconds: number): Promise<number> {
    const count = Number(await this.call(["INCR", key]));
    if (count === 1) {
      await this.call(["EXPIRE", key, Math.max(1, Math.floor(ttlSeconds))]);
    }
    return count;
  }
}

let singleton: StateStore | null = null;

export function getStateStore(): StateStore {
  if (singleton) return singleton;
  const url = process.env.REDIS_REST_URL;
  const token = process.env.REDIS_REST_TOKEN;
  singleton =
    url && token
      ? new RestRedisStateStore(url, token)
      : new MemoryStateStore();
  return singleton;
}
