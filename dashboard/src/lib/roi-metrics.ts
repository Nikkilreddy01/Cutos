/**
 * SOC ROI & operational efficiency metrics for executive dashboards.
 */

export interface RoiInputs {
  rawEvents: number;
  triagedAlerts: number;
  verifiedIncidents: number;
  truePositives: number;
  falsePositives: number;
  mttdSeconds: number[];
  mttrSeconds: number[];
  minutesPerManualTriage?: number;
}

export interface RoiSummary {
  alertCompressionRatio: number;
  noiseReductionPercent: number;
  falsePositiveRatePercent: number;
  avgMttdMinutes: number;
  avgMttrMinutes: number;
  estimatedAnalystHoursSaved: number;
}

function average(values: number[]): number {
  if (values.length === 0) return 0;
  const total = values.reduce((acc, v) => acc + v, 0);
  return total / values.length;
}

export function computeRoiMetrics(input: RoiInputs): RoiSummary {
  const manualMinutes = input.minutesPerManualTriage ?? 6;
  const compressionRatio =
    input.verifiedIncidents > 0 ? input.rawEvents / input.verifiedIncidents : 0;
  const noiseReductionPercent =
    input.rawEvents > 0
      ? ((input.rawEvents - input.verifiedIncidents) / input.rawEvents) * 100
      : 0;
  const totalVerdicts = input.truePositives + input.falsePositives;
  const falsePositiveRatePercent =
    totalVerdicts > 0 ? (input.falsePositives / totalVerdicts) * 100 : 0;

  const autoFiltered = Math.max(0, input.triagedAlerts - input.verifiedIncidents);
  const estimatedAnalystHoursSaved = (autoFiltered * manualMinutes) / 60;

  return {
    alertCompressionRatio: Number(compressionRatio.toFixed(1)),
    noiseReductionPercent: Number(Math.max(0, noiseReductionPercent).toFixed(4)),
    falsePositiveRatePercent: Number(falsePositiveRatePercent.toFixed(2)),
    avgMttdMinutes: Number((average(input.mttdSeconds) / 60).toFixed(2)),
    avgMttrMinutes: Number((average(input.mttrSeconds) / 60).toFixed(2)),
    estimatedAnalystHoursSaved: Number(estimatedAnalystHoursSaved.toFixed(1)),
  };
}
