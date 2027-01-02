"use client";
import { useState } from "react";

type Review = {
  mode?: string;
  can_request?: boolean;
  approval_id?: string;
  expires_at?: string;
  error?: string;
  impact?: { blocked: boolean; reason?: string; share?: number };
};

export function ContainmentReview({
  ip,
  investigationId,
}: {
  ip: string;
  investigationId: string;
}) {
  const [action, setAction] = useState("block");
  const [result, setResult] = useState<Review>();
  const [approval, setApproval] = useState("");
  const [busy, setBusy] = useState(false);
  if (!ip || ip === "0.0.0.0") return null;
  async function submit(step: "preview" | "request" | "approve" | "deny") {
    setBusy(true);
    try {
      const response = await fetch("/api/block-ip", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          ip,
          action,
          investigation_id: investigationId,
          lease_seconds: 7200,
          dry_run: step === "preview",
          ...(step === "approve" || step === "deny"
            ? { approval_id: approval.trim(), decision: step }
            : {}),
        }),
      });
      setResult(await response.json());
    } catch {
      setResult({ error: "Unable to confirm response status." });
    } finally {
      setBusy(false);
    }
  }
  const style =
    "rounded-md border px-3 py-1.5 font-medium hover:bg-slate-100 disabled:opacity-50";
  return (
    <details className="max-w-sm text-xs text-slate-700">
      <summary className="cursor-pointer rounded-lg bg-slate-900 px-4 py-2 text-white">
        Review containment
      </summary>
      <fieldset disabled={busy} className="mt-3 space-y-3">
        <div className="flex gap-2">
          <select
            aria-label="Response action"
            value={action}
            className="rounded border p-1"
            onChange={(e) => {
              setAction(e.target.value);
              setResult(undefined);
              setApproval("");
            }}
          >
            <option value="block">Block {ip} for 2 hours</option>
            <option value="unblock">Release {ip}</option>
          </select>
          <button className={style} onClick={() => submit("preview")}>
            Preview
          </button>
        </div>
        <div role="status">
          {result?.impact?.reason || result?.error}
          {typeof result?.impact?.share === "number" && (
            <p>
              Share of discarded events in the last 15 minutes ·{" "}
              {(100 * result.impact.share).toFixed(1)}%
            </p>
          )}
          {result?.mode === "awaiting_approval" && (
            <p>
              Give a second analyst this reference within five minutes.{" "}
              <code className="block select-all break-all">
                {result.approval_id}
              </code>
            </p>
          )}
          {result?.mode === "execute" && (
            <p>
              {result.expires_at
                ? "Blocked until " +
                  new Date(result.expires_at).toLocaleString()
                : "Released"}
            </p>
          )}
        </div>
        {result?.mode === "dry_run" &&
          !result.impact?.blocked &&
          result.can_request && (
            <>
              <button className={style} onClick={() => submit("request")}>
                Request approval
              </button>
              <input
                className="w-full rounded border p-2"
                placeholder="Another analyst’s approval reference"
                value={approval}
                onChange={(e) => setApproval(e.target.value)}
              />
              <div className="flex gap-2">
                <button
                  className={style}
                  disabled={!approval.trim()}
                  onClick={() => submit("approve")}
                >
                  Approve and execute
                </button>
                <button
                  className={style}
                  disabled={!approval.trim()}
                  onClick={() => submit("deny")}
                >
                  Deny
                </button>
              </div>
            </>
          )}
      </fieldset>
    </details>
  );
}
