#!/bin/sh
# Write JSON request body
printf '{"alertIds":["298b8b20-510d-5913-9a7c-a96d099cf644"]}' > /tmp/req.json

# Make POST request
wget -q -O /tmp/resp.json --header="Content-Type: application/json" --post-file=/tmp/req.json "http://127.0.0.1:3001/api/investigations/create" 2>/tmp/wget_err.txt
CODE=$?
echo "EXIT CODE: $CODE"
echo "RESPONSE:"
cat /tmp/resp.json 2>/dev/null
echo ""
echo "WGET STDERR:"
cat /tmp/wget_err.txt 2>/dev/null

echo ""
echo "=== CHAIN OF CUSTODY ==="
wget -q -O- "http://127.0.0.1:3001/api/chain-of-custody?event_id=298b8b20-510d-5913-9a7c-a96d099cf644" 2>/dev/null | head -c 500
echo ""

echo ""
echo "=== XAI EXPLAIN ==="
wget -q -O- "http://127.0.0.1:3001/api/explain?event_id=298b8b20-510d-5913-9a7c-a96d099cf644" 2>/dev/null | head -c 500
echo ""
