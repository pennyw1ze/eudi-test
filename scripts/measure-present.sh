#!/usr/bin/env bash
# Time N pooled presentations against a running proxy, whatever is enrolled/connected.
# Works for every tier: tier 1 (software agents), tier 2 (phones over USB), tier 3 (internet).
#
#   scripts/measure-present.sh [PROXY_URL] [N] [WARMUP]
#
# The proxy must already hold two contributions (two user agents enrolled, or two devices
# connected and provisioned). Needs curl and python3.
set -euo pipefail
PROXY="${1:-http://127.0.0.1:4300}"
N="${2:-25}"
WARMUP="${3:-3}"

held=$(curl -s "$PROXY/api/contributions" | python3 -c 'import sys,json;print(len(json.load(sys.stdin)))' 2>/dev/null || echo 0)
echo "proxy $PROXY holds $held contribution(s)"
[ "$held" -ge 2 ] || { echo "need at least 2 contributions; connect/enroll both holders first" >&2; exit 1; }

for i in $(seq 1 "$WARMUP"); do curl -s -o /dev/null -X POST "$PROXY/api/present/pooled" -H 'Content-Type: application/json' -d '{}'; done

times=()
for i in $(seq 1 "$N"); do
  out=$(curl -sS -o /tmp/mp_body.$$ -w '%{http_code} %{time_total}' -X POST "$PROXY/api/present/pooled" -H 'Content-Type: application/json' -d '{}')
  code=${out%% *}; t=${out##* }
  st=$(python3 -c 'import json;print(json.load(open("/tmp/mp_body.'"$$"'")).get("status","?"))' 2>/dev/null || echo err)
  if [ "$code" = 200 ] && [ "$st" = presented ]; then times+=("$t"); else echo "  run $i excluded (code=$code status=$st)" >&2; fi
done
rm -f /tmp/mp_body.$$

printf '%s\n' "${times[@]}" | python3 -c "
import sys,statistics as S
xs=[float(x)*1000 for x in sys.stdin if x.strip()]; xs.sort()
if not xs: print('no successful runs'); raise SystemExit(1)
p=lambda q: xs[min(len(xs)-1,int(q*len(xs)))]
print('n=%d  median=%.1f ms  mean=%.1f ms  min=%.1f  max=%.1f  p95=%.1f'%(len(xs),S.median(xs),S.mean(xs),xs[0],xs[-1],p(0.95)))
"
