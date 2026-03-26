import sys, json
d = json.load(sys.stdin)
print("performanceTrends:", len(d.get("performanceTrends", [])), "items")
print("agentConfidence:", d.get("agentConfidence"))
print("xaiFeatures:", len(d.get("xaiFeatures", [])), "items")
if d.get("xaiFeatures"):
    for f in d["xaiFeatures"][:3]:
        print("  -", f["feature"], ":", f["importance"])
print("modelMetrics:", d.get("modelMetrics"))
print("investigations:", len(d.get("investigations", [])), "items")
print("agents:", len(d.get("agents", [])))
print("pipeline:", d.get("pipeline"))
