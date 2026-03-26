import sys, json, urllib.request

url = "http://10.148.0.3:8200/model/features"
try:
    req = urllib.request.urlopen(url, timeout=5)
    d = json.loads(req.read())
    print("Keys:", list(d.keys()))
    features = d.get("features", [])
    print("Feature count:", len(features))
    if features:
        print("First feature:", features[0])
        print("Has display_name:", "display_name" in features[0])
        print("Has feature key:", "feature" in features[0])
        print("Has importance:", "importance" in features[0])
except Exception as e:
    print("Error:", e)
