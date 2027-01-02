"use client";
import { useState } from "react";

export type Driver = {
  feature: string;
  display_name: string;
  shap_value: number;
  feature_value: number;
  original_score?: number;
  zero_score?: number;
};

export function FeatureReplay({
  features,
  eventId,
}: {
  features: Driver[];
  eventId: string;
}) {
  const [name, setName] = useState("");
  const options = features.filter(
    (f) => Number.isFinite(f.original_score) && Number.isFinite(f.zero_score),
  );
  const active = options.find((f) => f.feature === name) || options[0];
  if (!active)
    return (
      <p className="text-xs text-slate-500">
        This event predates stored counterfactual scores.
      </p>
    );
  return (
    <section className="rounded-md border p-4 text-sm space-y-2">
      <label className="flex flex-wrap gap-2 items-center font-medium">
        Set one model input to zero
        <select
          className="bg-background rounded border p-1"
          value={active.feature}
          onChange={(e) => setName(e.target.value)}
        >
          {options.map((f) => (
            <option key={f.feature} value={f.feature}>
              {f.display_name}
            </option>
          ))}
        </select>
      </label>
      <p aria-live="polite">
        Input {active.feature_value.toFixed(3)} → 0 · LightGBM score{" "}
        <strong>
          {active.original_score!.toFixed(4)} → {active.zero_score!.toFixed(4)}
        </strong>
      </p>
      <p className="text-xs text-muted-foreground">
        Triage scored this change at ingestion with all other inputs fixed. The
        stored verdict stays unchanged.
      </p>
      <code className="break-all text-xs">triage_scores / {eventId}</code>
    </section>
  );
}
