"""Authenticated client for local dashboard checks."""
import http.cookiejar
import json
import os
import urllib.request


def login():
    base = os.environ.get("CUTOS_DASHBOARD_URL", "http://localhost:3001").rstrip("/")
    credentials = {
        "username": os.getenv("CUTOS_AUTH_USER") or os.environ["CLIF_AUTH_USER"],
        "password": os.getenv("CUTOS_AUTH_PASS") or os.environ["CLIF_AUTH_PASS"],
    }
    client = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
    request = urllib.request.Request(
        base + "/api/auth",
        data=json.dumps(credentials).encode(),
        headers={"Content-Type": "application/json"},
    )
    with client.open(request, timeout=10) as response:
        if json.load(response).get("ok") is not True:
            raise RuntimeError("Dashboard login failed")
    return client, base
