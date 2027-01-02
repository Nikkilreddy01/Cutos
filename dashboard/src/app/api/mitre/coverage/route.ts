import { requireRole } from "@/lib/auth";
import { promises as fs } from "fs";
import path from "path";
import { NextResponse } from "next/server";

export const dynamic = "force-dynamic";

const CORE_TACTICS = [
  "reconnaissance",
  "resource_development",
  "initial_access",
  "execution",
  "persistence",
  "privilege_escalation",
  "defense_evasion",
  "credential_access",
  "discovery",
  "lateral_movement",
  "collection",
  "command_and_control",
  "exfiltration",
  "impact",
] as const;

interface RuleSummary {
  id: string;
  title: string;
  severity: string;
  status: string;
  category: string;
  path: string;
  techniques: string[];
  tactics: string[];
}

const TECHNIQUE_RE = /^attack\.(t\d{4}(?:\.\d{3})?)$/i;
const KV_RE = /^([A-Za-z0-9_-]+):\s*(.*)$/;
const LIST_ITEM_RE = /^\s*-\s*(.+?)\s*$/;

function stripQuotes(value: string): string {
  const trimmed = value.trim();
  if (
    trimmed.length >= 2 &&
    ((trimmed.startsWith('"') && trimmed.endsWith('"')) ||
      (trimmed.startsWith("'") && trimmed.endsWith("'")))
  ) {
    return trimmed.slice(1, -1).trim();
  }
  return trimmed;
}

function parseSigmaRule(content: string, relPath: string, category: string): RuleSummary {
  const stem = path.basename(relPath, path.extname(relPath));
  const rule: RuleSummary = {
    id: stem,
    title: stem,
    severity: "unknown",
    status: "unknown",
    category,
    path: relPath,
    techniques: [],
    tactics: [],
  };

  let inTags = false;
  for (const rawLine of content.split(/\r?\n/)) {
    const stripped = rawLine.trim();
    if (!stripped || stripped.startsWith("#")) continue;

    if (!rawLine.startsWith(" ") && !rawLine.startsWith("\t")) {
      inTags = false;
      const kv = KV_RE.exec(stripped);
      if (!kv) continue;
      const key = kv[1].toLowerCase();
      const val = stripQuotes(kv[2]);
      if (key === "id" && val) rule.id = val;
      else if (key === "title" && val) rule.title = val;
      else if (key === "severity" && val) rule.severity = val;
      else if (key === "status" && val) rule.status = val;
      else if (key === "category" && val) rule.category = val;
      else if (key === "tags") inTags = true;
      else if (key === "detection") break;
      continue;
    }

    if (inTags) {
      const item = LIST_ITEM_RE.exec(rawLine);
      if (!item) continue;
      const tag = stripQuotes(item[1]).toLowerCase();
      const tech = TECHNIQUE_RE.exec(tag);
      if (tech) {
        const id = tech[1].toUpperCase();
        if (!rule.techniques.includes(id)) rule.techniques.push(id);
      } else if (tag.startsWith("attack.")) {
        const tactic = tag.slice("attack.".length).replace(/-/g, "_");
        if (!rule.tactics.includes(tactic)) rule.tactics.push(tactic);
      }
    }
  }

  return rule;
}

async function collectYamlFiles(dir: string): Promise<string[]> {
  const entries = await fs.readdir(dir, { withFileTypes: true });
  const files: string[] = [];
  for (const entry of entries) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      files.push(...(await collectYamlFiles(full)));
    } else if (entry.isFile() && /\.(ya?ml)$/i.test(entry.name)) {
      files.push(full);
    }
  }
  return files.sort();
}

/**
 * GET /api/mitre/coverage — Live MITRE ATT&CK coverage derived from Sigma rules.
 */
export async function GET() {
  const access = await requireRole("read_only");
  if (access instanceof Response) return access;
  try {
    const rulesRoot =
      process.env.SIGMA_RULES_DIR ||
      path.resolve(process.cwd(), "..", "agents", "hunter", "sigma", "rules");

    const files = await collectYamlFiles(rulesRoot);
    const rules: RuleSummary[] = [];
    const byTechnique: Record<string, RuleSummary[]> = {};
    const byTactic: Record<string, RuleSummary[]> = {};
    const bySeverity: Record<string, number> = {};

    for (const file of files) {
      const content = await fs.readFile(file, "utf-8");
      const rel = path.relative(rulesRoot, file).replace(/\\/g, "/");
      const category = path.dirname(rel) === "." ? "general" : path.dirname(rel);
      const parsed = parseSigmaRule(content, rel, category);
      rules.push(parsed);

      bySeverity[parsed.severity] = (bySeverity[parsed.severity] ?? 0) + 1;
      for (const tech of parsed.techniques) {
        (byTechnique[tech] ??= []).push(parsed);
      }
      for (const tactic of parsed.tactics) {
        (byTactic[tactic] ??= []).push(parsed);
      }
    }

    const coveredTactics = CORE_TACTICS.filter((t) => Boolean(byTactic[t]?.length));
    const uncoveredTactics = CORE_TACTICS.filter((t) => !byTactic[t]?.length);

    return NextResponse.json({
      total_rules: rules.length,
      total_techniques: Object.keys(byTechnique).length,
      tactic_coverage: {
        covered: coveredTactics,
        uncovered: uncoveredTactics,
        covered_count: coveredTactics.length,
        total_core_tactics: CORE_TACTICS.length,
        coverage_percent: Number(
          ((coveredTactics.length / CORE_TACTICS.length) * 100).toFixed(1),
        ),
      },
      by_severity: bySeverity,
      techniques: byTechnique,
      tactics: byTactic,
    });
  } catch (err) {
    const message = err instanceof Error ? err.message : "Unknown error";
    return NextResponse.json(
      { error: "Failed to compute MITRE ATT&CK coverage", detail: message },
      { status: 500 },
    );
  }
}
