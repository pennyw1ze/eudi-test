#!/usr/bin/env bash
#
# Drive the distributed pooling attack (Attack A) end to end:
#
#   1. issue a PID to user agent A (as Anna Bianchi) and a degree to user agent B
#      (as Jan Kowalski) — two different subjects, two different device keys, each key
#      resident in its own container;
#   2. enroll both credentials into the proxy (the proxy learns the credential and the
#      agent's device PUBLIC key, never the private key);
#   3. have the proxy answer the verifier's combined request, relaying each proof of
#      possession to the agent that holds the key, and print the verdict.
#
# Requires the reference stack (make up) and the pooling containers (make pooling-up) to be
# running. Needs curl and python3.
set -euo pipefail

PROXY="${PROXY_URL:-http://127.0.0.1:4300}"
USER_A="${USER_A_URL:-http://127.0.0.1:4201}"
USER_B="${USER_B_URL:-http://127.0.0.1:4202}"

PID_CONFIG="${PID_CONFIG:-eu.europa.ec.eudi.pid_vc_sd_jwt}"
DEGREE_CONFIG="${DEGREE_CONFIG:-urn:eu.europa.ec.eudi:learning:credential:1:dc+sd-jwt-compact}"
USER_A_SUBJECT="${USER_A_SUBJECT:-abianchi}"
USER_B_SUBJECT="${USER_B_SUBJECT:-jkowalski}"

say() { printf '\n\033[1m==> %s\033[0m\n' "$*"; }
err() { printf '\033[31m%s\033[0m\n' "$*" >&2; }

# POST JSON; print the body; fail on a non-2xx.
post() {
  local url="$1" body="$2" out code
  out="$(curl -sS -w $'\n%{http_code}' -H 'Content-Type: application/json' -X POST "$url" -d "$body")"
  code="${out##*$'\n'}"; body="${out%$'\n'*}"
  printf '%s' "$body"
  [ "$code" -ge 200 ] && [ "$code" -lt 300 ] || { err "  HTTP $code from $url"; return 1; }
}

# Like post(), but retry a few times and treat an issuance whose JSON status is not
# "issued" as a failure. The reference issuer/keycloak can answer 500 for the first
# request or two right after the stack comes up.
post_issue() {
  local url="$1" body="$2" r status
  for attempt in 1 2 3 4 5; do
    if r="$(post "$url" "$body" 2>/dev/null)"; then
      status="$(printf '%s' "$r" | jqget "['status']" 2>/dev/null || echo '?')"
      if [ "$status" = "issued" ]; then printf '%s' "$r"; return 0; fi
    fi
    err "    issuance attempt $attempt did not succeed (status=${status:-error}); retrying…"
    sleep 4
  done
  printf '%s' "${r:-}"; return 1
}

jqget() { python3 -c 'import sys,json; d=json.load(sys.stdin); print(eval("d"+sys.argv[1]))' "$1"; }

say "Waiting for the proxy and the two user agents to answer"
for url in "$PROXY" "$USER_A" "$USER_B"; do
  for i in $(seq 1 60); do
    if curl -sf -o /dev/null "$url/api/health" 2>/dev/null; then
      echo "    $url ready"; break
    fi
    [ "$i" = 60 ] && { err "    $url never became ready"; exit 1; }
    sleep 1
  done
done

say "Issuing a PID to user agent A ($USER_A_SUBJECT)"
r="$(post_issue "$USER_A/api/issue" "{\"credentialConfigurationId\":\"$PID_CONFIG\",\"username\":\"$USER_A_SUBJECT\"}")" \
  || { err "PID issuance failed: $r"; exit 1; }
echo "    status: $(printf '%s' "$r" | jqget "['status']")"

say "Issuing a degree to user agent B ($USER_B_SUBJECT)"
r="$(post_issue "$USER_B/api/issue" "{\"credentialConfigurationId\":\"$DEGREE_CONFIG\",\"username\":\"$USER_B_SUBJECT\"}")" \
  || { err "Degree issuance failed: $r"; exit 1; }
echo "    status: $(printf '%s' "$r" | jqget "['status']")"

say "Enrolling both credentials into the proxy"
r="$(post "$PROXY/api/enroll-all" '{}')"
printf '%s\n' "$r" | python3 -c "
import sys,json
d=json.load(sys.stdin)
for a in d.get('agents',[]):
    print('    %s: enrolled %s (proxy now holds %s)' % (a.get('agent'), a.get('enrolled'), a.get('heldCredentials')))
"

say "Proxy presents the pooled response to the verifier"
r="$(post "$PROXY/api/present/pooled" '{}')"
printf '%s\n' "$r" | python3 -c "
import sys,json
d=json.load(sys.stdin)
print('    verdict         : %s' % d.get('status','?').upper())
print('    pooled          : %s (across %s agents)' % (d.get('pooled'), d.get('agentsPooled')))
for c in d.get('contributions',[]):
    print('      - query %s: %s  via %s  key %s...' % (c.get('queryId'), c.get('vct'), c.get('agent'), str(c.get('deviceKeyThumbprint'))[:16]))
if d.get('error'): print('    error           : %s' % d.get('error'))
"

status="$(printf '%s' "$r" | jqget "['status']")"
say "Done. Proxy session trace: ./runs/pooling-proxy/  (agents: ./runs/pooling-user-a, ./runs/pooling-user-b)"
[ "$status" = "presented" ] || { err "Presentation was not accepted (status=$status)."; exit 2; }
printf '\033[32mPooled presentation ACCEPTED by the unmodified reference verifier.\033[0m\n'
