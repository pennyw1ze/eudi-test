# Distributed pooling attack — latency results

Pooled presentation = one `vp_token` carrying a **PID (Anna Bianchi)** and a **university
degree (Jan Kowalski)**, each key-bound under a **different device key held by a different
holder**, assembled by the proxy and **accepted by the unmodified Commission reference
verifier**. Every number below is the end-to-end `POST /present/pooled` time as the proxy's
client sees it (verifier transaction + signed-request resolution + proof-of-possession relay
to the holders + `vp_token` dispatch + wallet-response read), median of 25 runs after 3 warmups.

## Headline numbers

| Tier | WSCD / transport | Median | Mean | min–max | p95 |
|---|---|---:|---:|---:|---:|
| 1 | software, container HTTP, loopback | 80 ms | — | — | — |
| 1 | software, WebSocket, loopback | 74.6 ms | 75 | 70–88 | 80 |
| 2 | **real S24 StrongBox + A53 TEE, USB, sequential** | ~166 ms | — | — | — |
| 2 | **real S24 StrongBox + A53 TEE, USB, parallel** | **146.7 ms** | 145.4 | 127–157 | 156 |
| 3 | **real S24 StrongBox + A53 TEE, WiFi, parallel** | **182.1 ms** | 185.7 | 156–237 | 224 |

Single-credential presents (one holder, isolates one hardware signature, USB):

| Credential / device | Median |
|---|---:|
| PID → S24 **StrongBox** | 139 ms |
| degree → A53 **TEE** | 91 ms |

## Decomposition (USB)

Solving the single-credential presents for the shared base:

- **Base** (verifier exchange + SD-JWT assembly, no hardware): **≈ 64 ms**
- **StrongBox signature + USB round-trip (S24): ≈ 75 ms**
- **TEE signature + USB round-trip (A53): ≈ 27 ms**

StrongBox is ~3× the TEE, as expected for a separate low-power secure element. The real-hardware
overhead over the software path is essentially the hardware signature itself (~75 ms StrongBox /
~27 ms TEE vs ~1–2 ms in software).

## Two findings for the paper

1. **Parallelising the two proofs of possession** (one line of concurrency in the proxy) drops
   the pooled present from ~166 ms (sequential) to **146.7 ms** — essentially equal to a *single*
   StrongBox present (139 ms) and **less** than one device signing both credentials (~214 ms est.).
   So pooling across two phones is no slower, often faster, than an honest single holder — a
   verifier cannot separate them by timing, independent of the session-timeout value.
2. **Over WiFi** the median rises to 182 ms with visibly more jitter (p95 224 ms, max 237 ms) —
   the real wireless RTT on the two proof round-trips. Still ~0.18 s, orders of magnitude under
   any realistic verifier session timeout (seconds).

## Scope / honesty notes

- Tier 3 here is a **genuine over-the-air WiFi/LAN** path (phones on WiFi → host `192.168.1.68`),
  not the public internet: the automated environment could not keep an ngrok tunnel alive. ngrok
  itself works (it established `https://…ngrok-free.app` → proxy); run it yourself for a public
  number: `ngrok http 4300`, then point the app at `wss://<id>.ngrok-free.app/ws/agent`. That adds
  more RTT than WiFi but changes nothing about acceptance.
- `setUserAuthenticationRequired(false)` so 25+ signatures run unattended — still real StrongBox /
  TEE signatures, just without a per-signature biometric gate.
- Hardware confirmed in the proxy trace: S24 = `STRONGBOX`, A53 = `TEE`.
