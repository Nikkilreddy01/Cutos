import crypto from "crypto";
import { promises as fs } from "fs";
import path from "path";
import { getStateStore, stateKey } from "./state-store";

export type RuleSeverity = "informational" | "low" | "medium" | "high" | "critical";

export interface RuleEntry {
  id: string;
  title: string;
  severity: RuleSeverity;
  status: string;
  category: string;
  source: "local" | "community";
  author?: string;
  license?: string;
  techniques: string[];
  tactics: string[];
  keywords: string[];
  enabled: boolean;
  overridden: boolean;
  overrideNote?: string;
  exceptions: string[];
}

export interface RuleOverride {
  enabled?: boolean;
  severity?: RuleSeverity;
  note?: string;
  exceptions?: string[];
  updatedBy?: string;
  updatedAt?: string;
}

const VALID_SEVERITIES = new Set<RuleSeverity>(["informational", "low", "medium", "high", "critical"]);
const OVERRIDES_KEY = "rule_overrides_v1";
const OVERRIDE_TTL_SECONDS = 86_400 * 365;

function sigmaDir(): string {
  return process.env.SIGMA_DIR || path.resolve(process.cwd(), "..", "agents", "hunter", "sigma");
}

function stripQuotes(value: string): string {
  const t = value.trim();
  if (t.length >= 2 && ((t.startsWith('"') && t.endsWith('"')) || (t.startsWith("'") && t.endsWith("'")))) {
    return t.slice(1, -1).trim();
  }
  return t;
}

function parseYamlRule(content: string, fallbackId: string, category: string): RuleEntry {
  const entry: RuleEntry = {
    id: fallbackId,
    title: fallbackId,
    severity: "medium",
    status: "production",
    category,
    source: "local",
    techniques: [],
    tactics: [],
    keywords: [],
    enabled: true,
    overridden: false,
    exceptions: [],
  };

  let section = "";
  for (const raw of content.split(/\r?\n/)) {
    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    if (!raw.startsWith(" ") && !raw.startsWith("\t")) {
      const idx = trimmed.indexOf(":");
      if (idx === -1) continue;
      const key = trimmed.slice(0, idx).trim().toLowerCase();
      const val = stripQuotes(trimmed.slice(idx + 1));
      if (key === "id" && val) entry.id = val;
      else if (key === "title" && val) entry.title = val;
      else if (key === "status" && val) entry.status = val;
      else if (key === "category" && val) entry.category = val;
      else if (key === "severity" && VALID_SEVERITIES.has(val.toLowerCase() as RuleSeverity)) {
        entry.severity = val.toLowerCase() as RuleSeverity;
      }
      section = key === "tags" || key === "detection" ? key : "";
      continue;
    }
    if (section === "tags" && trimmed.startsWith("-")) {
      const tag = stripQuotes(trimmed.slice(1)).toLowerCase();
      const tech = /^attack\.(t\d{4}(?:\.\d{3})?)$/i.exec(tag);
      if (tech) entry.techniques.push(tech[1].toUpperCase());
      else if (tag.startsWith("attack.")) entry.tactics.push(tag.slice(7).replace(/-/g, "_"));
    } else if (section === "detection" && trimmed.startsWith("-")) {
      const kw = stripQuotes(trimmed.slice(1));
      if (kw) entry.keywords.push(kw);
    }
  }
  return entry;
}

async function walkYaml(dir: string): Promise<string[]> {
  const results: string[] = [];
  let entries;
  try {
    entries = await fs.readdir(dir, { withFileTypes: true });
  } catch {
    return results;
  }
  for (const entry of entries) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) results.push(...(await walkYaml(full)));
    else if (entry.isFile() && /\.ya?ml$/i.test(entry.name)) results.push(full);
  }
  return results.sort();
}

export async function loadRuleOverrides(): Promise<Record<string, RuleOverride>> {
  try {
    const raw = await getStateStore().get(stateKey("cache", OVERRIDES_KEY));
    if (!raw) return {};
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === "object" ? (parsed as Record<string, RuleOverride>) : {};
  } catch {
    return {};
  }
}

export async function saveRuleOverride(
  ruleId: string,
  override: RuleOverride,
): Promise<Record<string, RuleOverride>> {
  const current = await loadRuleOverrides();
  const clean: RuleOverride = {
    updatedBy: override.updatedBy,
    updatedAt: new Date().toISOString(),
  };
  if (typeof override.enabled === "boolean") clean.enabled = override.enabled;
  if (override.severity && VALID_SEVERITIES.has(override.severity)) clean.severity = override.severity;
  if (typeof override.note === "string") clean.note = override.note.slice(0, 300);
  if (Array.isArray(override.exceptions)) {
    clean.exceptions = override.exceptions
      .map((e) => String(e).trim())
      .filter(Boolean)
      .slice(0, 50);
  }
  current[ruleId] = { ...current[ruleId], ...clean };
  await getStateStore().set(stateKey("cache", OVERRIDES_KEY), JSON.stringify(current), OVERRIDE_TTL_SECONDS);
  return current;
}

export function extractRuleStrings(detection: unknown): string[] {
  const out: string[] = [];
  if (!detection || typeof detection !== "object") return out;
  const visit = (node: unknown) => {
    if (out.length >= 24) return;
    if (typeof node === "string" && node.length >= 2 && node.length <= 120) out.push(node);
    else if (Array.isArray(node)) node.forEach(visit);
    else if (node && typeof node === "object") Object.values(node).forEach(visit);
  };
  for (const [k, v] of Object.entries(detection as Record<string, unknown>)) {
    if (k !== "condition") visit(v);
  }
  return Array.from(new Set(out));
}

export async function listAllRules(): Promise<{ rules: RuleEntry[]; rulesetDigest: string }> {
  const root = sigmaDir();
  const localDir = path.join(root, "rules");
  const files = await walkYaml(localDir);
  const rules: RuleEntry[] = [];

  for (const file of files) {
    const rel = path.relative(localDir, file).replace(/\\/g, "/");
    const cat = path.dirname(rel) === "." ? "general" : path.dirname(rel);
    const text = await fs.readFile(file, "utf8");
    rules.push(parseYamlRule(text, path.basename(rel, path.extname(rel)), cat));
  }

  try {
    const packText = await fs.readFile(path.join(root, "community.jsonl"), "utf8");
    for (const line of packText.split(/\r?\n/)) {
      if (!line.trim()) continue;
      const obj = JSON.parse(line);
      const tags: string[] = Array.isArray(obj.tags) ? obj.tags : [];
      const severity = String(obj.level || obj.severity || "medium").toLowerCase();
      rules.push({
        id: String(obj.id),
        title: String(obj.title || obj.id),
        severity: VALID_SEVERITIES.has(severity as RuleSeverity) ? (severity as RuleSeverity) : "medium",
        status: String(obj.status || "experimental"),
        category: String(obj.logsource?.category || "windows"),
        source: "community",
        author: obj.author ? String(obj.author) : undefined,
        license: obj.license ? String(obj.license) : undefined,
        techniques: tags
          .map((t) => /^attack\.(t\d{4}(?:\.\d{3})?)$/i.exec(t)?.[1]?.toUpperCase())
          .filter((v): v is string => Boolean(v)),
        tactics: tags
          .filter((t) => t.toLowerCase().startsWith("attack.") && !/^attack\.t\d/i.test(t))
          .map((t) => t.slice(7).replace(/-/g, "_")),
        keywords: extractRuleStrings(obj.detection),
        enabled: false,
        overridden: false,
        exceptions: [],
      });
    }
  } catch {
    // Community pack optional
  }

  const overrides = await loadRuleOverrides();
  const merged = rules.map((r) => {
    const ov = overrides[r.id];
    if (!ov) return r;
    return {
      ...r,
      enabled: typeof ov.enabled === "boolean" ? ov.enabled : r.enabled,
      severity: ov.severity && VALID_SEVERITIES.has(ov.severity) ? ov.severity : r.severity,
      overrideNote: ov.note,
      exceptions: ov.exceptions ?? r.exceptions,
      overridden: true,
    };
  });

  const digest = crypto
    .createHash("sha256")
    .update(JSON.stringify(merged.map((r) => [r.id, r.enabled, r.severity, r.exceptions])))
    .digest("hex");

  return { rules: merged, rulesetDigest: digest };
}

export function testEventAgainstRules(
  event: Record<string, unknown>,
  rules: RuleEntry[],
): Array<{ id: string; title: string; severity: RuleSeverity; source: string; matchedTerms: string[] }> {
  const haystack = JSON.stringify(event).toLowerCase();
  const matches: Array<{ id: string; title: string; severity: RuleSeverity; source: string; matchedTerms: string[] }> = [];
  for (const rule of rules) {
    if (!rule.enabled || rule.keywords.length === 0) continue;
    if (rule.exceptions.some((ex) => ex && haystack.includes(ex.toLowerCase()))) continue;
    const matchedTerms = rule.keywords.filter((kw) => {
      const normalized = kw.replace(/^\*+|\*+$/g, "").toLowerCase();
      return normalized.length >= 2 && haystack.includes(normalized);
    });
    if (matchedTerms.length > 0) {
      matches.push({
        id: rule.id,
        title: rule.title,
        severity: rule.severity,
        source: rule.source,
        matchedTerms,
      });
    }
  }
  return matches;
}
