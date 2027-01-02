import { requireRole } from "@/lib/auth";
import { NextResponse } from "next/server";
import { GET as getMitreCoverage } from "@/app/api/mitre/coverage/route";

export const dynamic = "force-dynamic";

const TACTIC_CONTROLS: Record<string, Record<string, string[]>> = {
  reconnaissance: { soc2: ["CC6.6", "CC7.2"], iso27001: ["A.8.20", "A.8.16"], pci_dss: ["10.4", "11.4"], nist_800_53: ["SI-4", "CA-7"] },
  resource_development: { soc2: ["CC7.2"], iso27001: ["A.5.7", "A.8.16"], pci_dss: ["10.4"], nist_800_53: ["PM-16", "SI-4"] },
  initial_access: { soc2: ["CC6.1", "CC6.6", "CC7.2"], iso27001: ["A.8.5", "A.8.20", "A.8.16"], pci_dss: ["8.3", "10.2", "11.4"], nist_800_53: ["AC-7", "IA-2", "SI-4"] },
  execution: { soc2: ["CC6.8", "CC7.2"], iso27001: ["A.8.7", "A.8.16"], pci_dss: ["5.2", "10.2"], nist_800_53: ["SI-3", "SI-4"] },
  persistence: { soc2: ["CC7.2", "CC8.1"], iso27001: ["A.8.9", "A.8.16"], pci_dss: ["10.2", "11.5"], nist_800_53: ["CM-3", "SI-7"] },
  privilege_escalation: { soc2: ["CC6.1", "CC6.3", "CC7.2"], iso27001: ["A.8.2", "A.8.16"], pci_dss: ["7.2", "10.2.2"], nist_800_53: ["AC-6", "AU-2"] },
  defense_evasion: { soc2: ["CC7.1", "CC7.2", "CC7.3"], iso27001: ["A.8.15", "A.8.16"], pci_dss: ["10.3", "10.7"], nist_800_53: ["AU-9", "SI-4"] },
  credential_access: { soc2: ["CC6.1", "CC7.2"], iso27001: ["A.8.5", "A.8.16"], pci_dss: ["8.3", "10.2.4"], nist_800_53: ["AC-7", "IA-5", "SI-4"] },
  discovery: { soc2: ["CC7.2"], iso27001: ["A.8.16", "A.8.20"], pci_dss: ["10.4", "11.4"], nist_800_53: ["SI-4"] },
  lateral_movement: { soc2: ["CC6.6", "CC7.2"], iso27001: ["A.8.22", "A.8.16"], pci_dss: ["1.3", "10.2"], nist_800_53: ["SC-7", "SI-4"] },
  collection: { soc2: ["CC6.7", "CC7.2"], iso27001: ["A.8.12", "A.8.16"], pci_dss: ["3.4", "10.2"], nist_800_53: ["SI-4", "SC-28"] },
  command_and_control: { soc2: ["CC6.6", "CC7.2"], iso27001: ["A.8.20", "A.8.23"], pci_dss: ["1.3", "10.4"], nist_800_53: ["SC-7", "SI-4"] },
  exfiltration: { soc2: ["CC6.7", "CC7.2", "CC7.3"], iso27001: ["A.8.12", "A.8.16"], pci_dss: ["3.4", "10.4"], nist_800_53: ["SC-7", "SI-4", "IR-4"] },
  impact: { soc2: ["A1.2", "CC7.3"], iso27001: ["A.8.14", "A.5.30"], pci_dss: ["12.10"], nist_800_53: ["CP-10", "IR-4", "SC-5"] },
};

const FRAMEWORKS = ["soc2", "iso27001", "pci_dss", "nist_800_53"] as const;

/**
 * GET /api/compliance — Compliance control coverage derived from active Sigma rules.
 */
export async function GET() {
  const access = await requireRole("read_only");
  if (access instanceof Response) return access;
  const mitreResp = await getMitreCoverage();
  if (!mitreResp.ok) {
    return mitreResp;
  }

  const coverage = (await mitreResp.json()) as {
    total_rules: number;
    tactic_coverage: { covered_count: number };
    tactics: Record<string, Array<{ id: string }>>;
  };

  const buckets: Record<string, Record<string, Set<string>>> = {
    soc2: {},
    iso27001: {},
    pci_dss: {},
    nist_800_53: {},
  };

  for (const [tactic, rules] of Object.entries(coverage.tactics || {})) {
    const map = TACTIC_CONTROLS[tactic];
    if (!map) continue;
    for (const fw of FRAMEWORKS) {
      for (const control of map[fw] || []) {
        const set = (buckets[fw][control] ??= new Set<string>());
        for (const r of rules) set.add(r.id);
      }
    }
  }

  const frameworks: Record<string, { controls_covered: number; controls: Record<string, string[]> }> = {};
  for (const fw of FRAMEWORKS) {
    const controls: Record<string, string[]> = {};
    for (const key of Object.keys(buckets[fw]).sort()) {
      controls[key] = Array.from(buckets[fw][key]).sort();
    }
    frameworks[fw] = { controls_covered: Object.keys(controls).length, controls };
  }

  return NextResponse.json({
    total_rules: coverage.total_rules,
    tactics_covered: coverage.tactic_coverage.covered_count,
    frameworks,
  });
}
