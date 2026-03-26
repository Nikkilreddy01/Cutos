#!/bin/sh
# Test dashboard API endpoints
BASE="http://127.0.0.1:3001"
ALERT_ID="298b8b20-510d-5913-9a7c-a96d099cf644"

echo "=== 1. CREATE INVESTIGATION ==="
RESULT=$(wget -qO- --header="Content-Type: application/json" --post-data="{\"alertIds\":[\"$ALERT_ID\"]}" "$BASE/api/investigations/create" 2>&1)
echo "$RESULT"

echo ""
echo "=== 2. CHAIN OF CUSTODY ==="
wget -qO- "$BASE/api/chain-of-custody?event_id=$ALERT_ID" 2>/dev/null | head -c 400
echo ""

echo ""
echo "=== 3. XAI EXPLANATION ==="
wget -qO- "$BASE/api/explain?event_id=$ALERT_ID" 2>/dev/null | head -c 500
echo ""

echo ""
echo "=== 4. THREAT INTEL ==="
wget -qO- "$BASE/api/threat-intel" 2>/dev/null | head -c 500
echo ""

echo ""
echo "=== 5. REPORTS ==="
wget -qO- "$BASE/api/reports" 2>/dev/null | head -c 500
echo ""

echo ""
echo "=== 6. INVESTIGATIONS LIST ==="
wget -qO- "$BASE/api/investigations" 2>/dev/null | head -c 500
echo ""

echo ""
echo "=== DONE ==="
