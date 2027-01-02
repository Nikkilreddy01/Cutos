import type { PlaybookActionType } from "./soar";

const paths = {
  block_ip: "/api/block-ip", unblock_ip: "/api/unblock-ip",
  block_user: "/api/block", unblock_user: "/api/unblock",
  list_ip: "/api/blocked-ips", list_user: "/api/blocked-users",
};
type Action = Exclude<PlaybookActionType, "notify_webhook"> | "list_ip" | "list_user";

export interface ResponseAdapter {
  request(action: Action, payload?: Record<string, unknown>): Promise<Response>;
}

export const responseAdapter: ResponseAdapter = {
  request(action, payload) {
    const token = process.env.CUTOS_RESPONSE_TOKEN;
    if (!token || token.length < 32) throw new Error("Response adapter credential missing");
    const base = process.env.SECUREBANK_URL || "http://clif-securebank:5000";
    return fetch(base + paths[action], {
      method: payload ? "POST" : "GET", redirect: "error", cache: "no-store",
      headers: { "Content-Type": "application/json", Authorization: "Bearer " + token },
      body: payload ? JSON.stringify(payload) : undefined, signal: AbortSignal.timeout(5000),
    });
  },
};
