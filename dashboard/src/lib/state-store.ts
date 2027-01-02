export interface StateStore {
  get(key: string): Promise<string | null>;
  set(key: string, value: string, ttlSeconds: number): Promise<void>;
  /** Consume one token and return retry delay in seconds (zero if allowed). */
  consume(key: string, capacity: number, rate: number): Promise<number>;
}

type Entry = { value: string; expires: number };

export class MemoryStateStore implements StateStore {
  private readonly entries = new Map<string, Entry>();
  private nextCleanup = 0;

  private read(key: string): string | null {
    const entry = this.entries.get(key);
    return entry && entry.expires > Date.now() ? entry.value : null;
  }

  async get(key: string) {
    return this.read(key);
  }

  async set(key: string, value: string, ttlSeconds: number) {
    const now = Date.now();
    if (now >= this.nextCleanup) {
      this.entries.forEach((item, k) => {
        if (item.expires <= now) this.entries.delete(k);
      });
      this.nextCleanup = now + 30_000;
    }
    if (this.entries.size >= 50_000 && !this.entries.has(key)) {
      throw new Error("State store capacity exceeded");
    }
    this.entries.set(key, { value, expires: now + ttlSeconds * 1000 });
  }

  async consume(key: string, capacity: number, rate: number) {
    // No await between read and write, so concurrent requests cannot race.
    const now = Date.now();
    const [balance, last] = JSON.parse(this.read(key) ?? "null") ?? [capacity, now];
    const tokens = Math.min(capacity, balance + Math.max(0, now - last) * rate / 1000);
    const retry = tokens < 1 ? Math.ceil((1 - tokens) / rate) : 0;
    await this.set(key, JSON.stringify([retry ? tokens : tokens - 1, now]), Math.ceil(capacity / rate));
    return retry;
  }
}

// One atomic operation. Use the Redis clock to avoid skew across replicas.
const TOKEN_BUCKET = `
local t = redis.call("TIME")
local now = t[1] * 1000 + math.floor(t[2] / 1000)
local capacity, rate = tonumber(ARGV[1]), tonumber(ARGV[2])
local prior = redis.call("HMGET", KEYS[1], "tokens", "last")
local elapsed = math.max(0, now - (tonumber(prior[2]) or now))
local tokens = math.min(capacity, (tonumber(prior[1]) or capacity) + elapsed * rate / 1000)
local retry = 0
if tokens < 1 then retry = math.ceil((1 - tokens) / rate) else tokens = tokens - 1 end
redis.call("HSET", KEYS[1], "tokens", tokens, "last", now)
redis.call("EXPIRE", KEYS[1], math.ceil(capacity / rate))
return retry
`;

export class RestRedisStateStore implements StateStore {
  constructor(private readonly baseUrl: string, private readonly token: string) {}

  private async call(command: unknown[]) {
    const resp = await fetch(this.baseUrl, {
      method: "POST",
      headers: { Authorization: `Bearer ${this.token}`, "Content-Type": "application/json" },
      body: JSON.stringify(command),
      signal: AbortSignal.timeout(500),
      cache: "no-store",
      redirect: "error",
    });
    if (!resp.ok) throw new Error(`State store returned HTTP ${resp.status}`);
    const data = await resp.json();
    if (data.error || !("result" in data)) throw new Error("Redis command failed");
    return data.result as unknown;
  }

  async approvePair(key: string, actor: string) {
    const result = await this.call(["EVAL", `
      local first = redis.call("GET", KEYS[1])
      if not first then
        redis.call("SET", KEYS[1], ARGV[1], "EX", 300)
        return 0
      end
      if first == ARGV[1] or first == "consumed" then return 0 end
      redis.call("SET", KEYS[1], "consumed", "EX", 300)
      return 1
    `, 1, key, actor]);
    return result === 1;
  }

  async get(key: string) {
    const result = await this.call(["GET", key]);
    return typeof result === "string" ? result : null;
  }

  async set(key: string, value: string, ttlSeconds: number) {
    await this.call(["SET", key, value, "EX", Math.max(1, Math.ceil(ttlSeconds))]);
  }

  async consume(key: string, capacity: number, rate: number) {
    const result = await this.call(["EVAL", TOKEN_BUCKET, 1, key, capacity, rate]);
    if (typeof result !== "number" || !Number.isSafeInteger(result) || result < 0) {
      throw new Error("Invalid limiter response");
    }
    return result;
  }
}

let singleton: StateStore | undefined;
export function getStateStore(): StateStore {
  if (singleton) return singleton;
  const { REDIS_REST_URL: url, REDIS_REST_TOKEN: token } = process.env;
  if (!!url !== !!token) throw new Error("Incomplete Redis configuration");
  singleton = url && token ? new RestRedisStateStore(url, token) : new MemoryStateStore();
  return singleton;
}

export function stateKey(kind: "cache" | "rate", key: string) {
  return JSON.stringify(["cutos", process.env.CUTOS_STATE_NAMESPACE, process.env.CUTOS_TENANT_ID, kind, key]);
}
