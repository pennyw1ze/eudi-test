# EUDI pooling signer (Android)

A minimal on-device **signing oracle** for the distributed pooling-attack latency measurements
(tiers 2 and 3). It generates a P-256 key in **StrongBox** (falling back to the **TEE**), dials
the pooling proxy over a WebSocket, registers the *public* key, and on each request signs the
given bytes with the private key and returns the raw DER signature. The private key never leaves
the device; there is no JOSE or credential logic on the phone — the host does all of that.

This is the same protocol the testbed's `ROLE=mockdevice` speaks; the only difference is the key
lives in the AndroidKeyStore.

## Build

Open `android-signer/` in Android Studio (it will create the Gradle wrapper and sync), then Run
on each device — or from the command line once a wrapper exists:

```
cd android-signer
gradle wrapper            # once, if not using Android Studio
./gradlew assembleDebug
adb -s <serial> install -r app/build/outputs/apk/debug/app-debug.apk
```

Devices: an S24 Ultra reports `STRONGBOX`; a Galaxy A53 has no StrongBox and reports `TEE`
(the app detects and reports whichever the key actually landed in).

## Run

Start the proxy on your computer (reachable on port 4300):

```
# from the repo root, with the reference stack already up (make up)
ROLE=proxy TESTBED_PORT=4300 wallet-core/build/install/wallet-core/bin/wallet-core
```

In the app set **label**, **credential configuration id**, and **issuer login subject** per
device, then set the **URL** and tap *Connect*:

- **Tier 2 — USB, no internet.** Per phone: `adb -s <serial> reverse tcp:4300 tcp:4300`.
  App URL: `ws://127.0.0.1:4300/ws/agent`. The phone reaches the proxy over the cable.
- **Tier 3 — genuine internet.** Expose the proxy publicly, e.g. a Cloudflare quick tunnel:
  `cloudflared tunnel --url http://localhost:4300` → it prints `https://<id>.trycloudflare.com`.
  App URL: `wss://<id>.trycloudflare.com/ws/agent`. Phones on cellular reach it over the internet.

Suggested pairing (so the combined request needs both holders):

| device | label | credential configuration id | subject |
|---|---|---|---|
| phone A | `phone-a` | `eu.europa.ec.eudi.pid_vc_sd_jwt` | `abianchi` |
| phone B | `phone-b` | `urn:eu.europa.ec.eudi:learning:credential:1:dc+sd-jwt-compact` | `jkowalski` |

On *Connect*, the proxy provisions a credential bound to that phone's key (the app logs
`provisioned …`). Once both phones show provisioned:

```
scripts/measure-present.sh http://127.0.0.1:4300 25     # median/mean/min/max/p95 in ms
```

Tap *Disconnect* when done — the key is deleted from the keystore.

## Notes

- `setUserAuthenticationRequired(false)` so 25+ signatures run unattended; still a real hardware
  key. Reported `securityLevel` tells you where each key actually landed.
- Cleartext (`ws://`) is permitted only so tier 2 can use `adb reverse` to `127.0.0.1`; tier 3
  uses `wss://`.
