# Proof of execution — distributed pooling attack on real devices

Artifacts from running the distributed pooling attack against the **unmodified Commission
reference issuer and verifier**, with the two colluding holders being **two real phones**:

- **Samsung Galaxy S24 Ultra** — key in **StrongBox** (dedicated secure element), holds the PID.
- **Samsung Galaxy A53** — key in the **TEE** (TrustZone; the A53 has no StrongBox), holds the degree.

Each phone runs the `android-signer` app: it generates a P-256 key in hardware, dials the proxy
over a WebSocket, and signs proofs of possession on request. The private keys never leave the
phones. The proxy holds both credentials and assembles one `vp_token` the verifier accepts.

## Files

| File | What it shows |
|---|---|
| `screenshots/s24-strongbox-app.png` | S24 app (tier 2, USB): provisioned a PID, dozens of signed proofs of possession |
| `screenshots/a53-tee-app.png` | A53 app (tier 2, USB): provisioned the degree, signed proofs of possession |
| `screenshots/s24-wifi.png` | S24 app connected over WiFi (`ws://192.168.1.68:4300`) |
| `screenshots/a53-wifi.png` | A53 app connected over WiFi, signing |
| `accepted-presentation.json` | Full `vp_token` the reference verifier **accepted**: two credentials, two device-key thumbprints, one nonce |
| `proxy-trace-excerpt.json` | Proxy crypto-trace: each key binding signed on `STRONGBOX`/`TEE (remote device)`, verifier verdict |
| `tier2-parallel.txt` | Tier-2 latency (real hardware, USB, parallel): median 146.7 ms |
| `tier3-wifi.txt` | Tier-3 latency (real hardware, WiFi): median 182.1 ms |
| `tier3-ngrok-url.txt` | (if present) the ngrok public URL from an internet attempt |
| `RESULTS.md` | Full results table, decomposition, and findings |

See `RESULTS.md` for the numbers and `../android-signer/README.md` for how to reproduce.
