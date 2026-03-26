#!/bin/bash
# Patch script for AI Agents page
# Applies changes incrementally to the working original page.tsx
set -e

FILE="/opt/clif/dashboard/src/app/ai-agents/page.tsx"
echo "Patching $FILE ..."

# 1. Add interface fields - insert after "drift?" block closing brace
# Find the line with just "}" that closes the interface (after drift)
# Replace the closing "}" of AgentsResponse with new fields + "}"
sed -i '/^  drift?: {/,/^  };/{
  /^  };/a\
  investigations?: Array<{\
    id?: string;\
    event_type?: string;\
    severity?: string;\
    timestamp?: string;\
  }>;\
  total_agents?: number;\
  active_agents?: number;\
  performanceTrends?: Array<{ hour: string; triage: number; hunter: number; verifier: number }>;\
  agentConfidence?: { triage: number; hunter: number; verifier: number };\
  xaiFeatures?: Array<{ feature: string; importance: number }>;\
  modelMetrics?: { recall: number; precision: number };
}' "$FILE"

echo "Step 1: Interface fields added"

# 2. Replace static PERF_DATA with a fallback-capable version
# Delete the entire PERF_DATA constant (multi-line from "const PERF_DATA" to "];")
sed -i '/^\/\* Deterministic 24h/,/^];/d' "$FILE"
# Insert a comment placeholder where it was
sed -i '/^\/\* Pipeline activity/i\/* PERF_DATA: now loaded from API inside the component */' "$FILE"

echo "Step 2: Static PERF_DATA removed"

# 3. Replace static ACTIVITY_LOG
sed -i '/^\/\* Pipeline activity/,/^];/d' "$FILE"
sed -i '/^\/\* XAI feature/i\/* ACTIVITY_LOG: now computed from API investigations */' "$FILE"

echo "Step 3: Static ACTIVITY_LOG removed"

# 4. Replace static XAI_FEATURES  
sed -i '/^\/\* XAI feature/,/^];/d' "$FILE"
sed -i '/^\/\* Model leaderboard/i\/* XAI_FEATURES: now loaded from API */' "$FILE"

echo "Step 4: Static XAI_FEATURES removed"

# 5. Replace static MODELS
sed -i '/^\/\* Model leaderboard/,/^];/d' "$FILE"

echo "Step 5: Static MODELS removed"

# 6. Add dynamic data computation after "const pipeline = data?.pipeline;"
# Using awk for multi-line insertion
TMPFILE=$(mktemp)
awk '
/const pipeline = data\?\.pipeline;/ {
  print $0
  print ""
  print "  const PERF_DATA = data?.performanceTrends || [];"
  print "  const confidence = data?.agentConfidence || { triage: 0, hunter: 0, verifier: 0 };"
  print "  const xaiFeatures = data?.xaiFeatures || [];"
  print "  const mMetrics = data?.modelMetrics || { recall: 0, precision: 0 };"
  print ""
  print "  const XAI_COLORS = [\"bg-blue-500\", \"bg-cyan-500\", \"bg-violet-500\", \"bg-amber-500\", \"bg-emerald-500\", \"bg-rose-500\", \"bg-indigo-500\", \"bg-orange-500\"];"
  print ""
  print "  const MODELS = agents"
  print "    .filter((a) => a.status === \"active\" || a.status === \"unhealthy\")"
  print "    .map((a, i) => ({"
  print "      rank: `#${i + 1}`,"
  print "      model: a.name.charAt(0).toUpperCase() + a.name.slice(1),"
  print "      recall: a.name === \"triage\" ? mMetrics.recall : a.name === \"hunter\" ? mMetrics.recall : 0,"
  print "      precision: a.name === \"triage\" ? mMetrics.precision : a.name === \"hunter\" ? mMetrics.recall : mMetrics.precision,"
  print "      status: a.status === \"active\" ? \"ACTIVE\" : \"OFFLINE\","
  print "      statusCls: a.status === \"active\" ? \"text-emerald-600 bg-emerald-50\" : \"text-red-600 bg-red-50\","
  print "    }));"
  print ""
  print "  const ACTIVITY_LOG = (() => {"
  print "    const investigations = data?.investigations;"
  print "    if (!investigations?.length) return [];"
  print "    const colors: Record<string, { agent: string; color: string; dot: string }> = {"
  print "      critical: { agent: \"HUNTER_AGENT\", color: \"text-red-500\", dot: \"bg-red-500\" },"
  print "      high: { agent: \"TRIAGE_AGENT\", color: \"text-amber-500\", dot: \"bg-amber-500\" },"
  print "    };"
  print "    return investigations.slice(0, 4).map((inv) => {"
  print "      const cfg = colors[String(inv.severity || \"\")] || { agent: \"PIPELINE\", color: \"text-blue-500\", dot: \"bg-blue-500\" };"
  print "      return {"
  print "        agent: cfg.agent,"
  print "        color: cfg.color,"
  print "        dot: cfg.dot,"
  print "        text: String(inv.event_type || \"Investigation\"),"
  print "        highlight: String(inv.id || \"\").slice(0, 12),"
  print "        extra: `Severity: ${String(inv.severity || \"unknown\")}`,"
  print "        time: inv.timestamp ? timeAgo(String(inv.timestamp)) : \"\","
  print "      };"
  print "    });"
  print "  })();"
  print ""
  print "  const XAI_FEATURES = (xaiFeatures).map((f: { feature: string; importance: number }, i: number) => ({"
  print "    ...f,"
  print "    color: XAI_COLORS[i % XAI_COLORS.length],"
  print "  }));"
  next
}
{ print }
' "$FILE" > "$TMPFILE" && mv "$TMPFILE" "$FILE"

echo "Step 6: Dynamic data computation added"

# 7. Fix Agent Confidence to use real confidence values
sed -i 's/{ label: "Triage", pct: 94.2/{ label: "Triage", pct: Math.round((confidence.triage || 0) * 100)/' "$FILE"
sed -i 's/{ label: "Hunter", pct: 91.5/{ label: "Hunter", pct: Math.round((confidence.hunter || 0) * 100)/' "$FILE"
sed -i 's/{ label: "Verifier", pct: 97.1/{ label: "Verifier", pct: Math.round((confidence.verifier || 0) * 100)/' "$FILE"

echo "Step 7: Agent Confidence uses real values"

# 8. Fix XAI Feature Importance bar scaling
# Change from static 0.5 max to dynamic relative scaling  
sed -i 's/style={{ width: `${(f.importance \/ 0.5) \* 100}%` }}/style={{ width: `${Math.min(100, (f.importance \/ (XAI_FEATURES[0]?.importance || 0.1)) * 100)}%` }}/' "$FILE"

echo "Step 8: XAI bar scaling relative to max"

# 9. Remove PieChart import (not needed)
# The original file doesn't import PieChart  

# 10. Strip any CR characters
sed -i 's/\r$//' "$FILE"

echo ""
echo "=== PATCH COMPLETE ==="
wc -l "$FILE"
echo "First line hex:"
head -c 10 "$FILE" | xxd
