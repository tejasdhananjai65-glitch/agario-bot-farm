# agario-bot-farm

Reverse-engineering notes and analysis tooling for the Agar.io-mobile bot-farm protocol — how a
third-party mod talks to its operator's server, and how a self-hosted bot farm reimplements the
game protocol underneath it.

**The main document is [`docs/agario-bot-farm.md`](docs/agario-bot-farm.md).** Start there.

> **Status:** the mod's control protocol is fully mapped (framing, both ports, both packet-id
> tables, key lifecycle). The live game transport is still blocked on TLS-stack fingerprinting, not
> on protocol work.

---

## What this is

Two investigations that meet in the middle:

1. **A commercial mod's control protocol.** A modified Agar.io-mobile APK carries an injected
   `com.android.support` package that opens a plain TCP socket to its operator, registers, and
   receives a heartbeat. It never speaks the game protocol — it relays the player's touch input,
   and the operator's server owns real logged-in game accounts. This repository recovers that
   protocol: length-prefixed JSON, two ports, a `{"id", "data"}` envelope, and a reversed host
   string.
2. **A self-hosted bot farm.** A sibling Node.js project reimplements Agar.io-mobile's *game*
   protocol (v23) directly: XOR cipher, int32 set-target packets, LZ4 world updates. It is verified
   against a local mock server and has never completed a live connection.

The findings are written up for peers, with every conclusion traced to the script or log it came
from.

## Layout

```
.
├── README.md                     ← you are here
├── LICENSE                       ← MIT
├── .gitignore
├── docs/
│   └── agario-bot-farm.md         ← the main technical document
└── scripts/
    ├── README.md                 ← per-script purpose, inputs and outputs
    ├── _paths.py                 ← repository-relative path anchors
    ├── ag1.py … ag15.py          ← the investigation, in chronological order
    ├── ag16_packetswitch.py      ← the verified packet-map decoder (run this one)
    ├── apk_scan.py               ← supporting tools
    ├── apk_scan2.py
    ├── axml.py
    ├── dexstr.py
    ├── dump_dex13.py
    ├── dump_so.py
    ├── filter_so.py
    ├── labels.py
    ├── manifest_scan.py
    └── probe.js                  ← read-only live-host reachability probe
```

## Reading the scripts as stages

The `ag*.py` numbering is the **chronology of the investigation**, not a ranking. Read them in
order and you read the investigation in order; each script tests one hypothesis and the next script
exists because of what the previous one showed.

| Stage | Scripts | What was going on |
|---|---|---|
| 0 — surface the archive | `apk_scan.py`, `apk_scan2.py`, `manifest_scan.py`, `axml.py` | What is in the APK? A marker sweep across every asset, DEX and native library splits it in two: ordinary game code, and the mod's injected package. The marker `partyCode` turns up in the *engine* library, which is the first sign the mod is not only Java. |
| 1 — find the injected DEX | `ag1.py`, `ag2.py`, `ag3.py`, `ag4.py`, `dump_dex13.py`, `dexstr.py`, `dump_so.py`, `filter_so.py`, `labels.py` | Locate the mod's code. `ag2.py` matches the class name without the `L…;` descriptor and finds nothing; `ag3.py` fixes that and dumps all 89 classes; `ag4.py` produces the definitive member list of `botManager`. |
| 2 — protocol-bearing methods | `ag5.py`, `ag6.py`, `ag7.py`, `ag8.py`, `ag9.py`, `ag10.py` | Disassemble the interesting methods. `ag7.py` reveals the lambdas were desugared into synthetic classes whose bodies are one-line trampolines — so `ag8.py` finds nothing and `ag10.py` goes straight to the `lambda$…` methods where the logic actually is. |
| 3 — the packet dispatch table | `ag11.py` … `ag15.py` | Recover which server packet id maps to which handler. Five attempts, one wrong constant: they scan for the *sparse*-switch ident `0x0200` while the code uses a *packed* switch (`0x0100`). |
| 4 — the corrected decoder | `ag16_packetswitch.py` | Fixes the ident, the struct layout and the branch base, and *derives* each handler name from the bytecode instead of assuming it. |

Two of the scripts (`ag2.py`, `ag8.py`) print nothing and three (`ag11.py`, `ag12.py`, `ag14.py`)
raise `struct.error`. That is deliberate: they are the historical record of hypotheses that were
tested and ruled out, and their logic is left intact so the record stays honest.
[`scripts/README.md`](scripts/README.md) explains each one in detail.

## Findings in brief

Full detail, with citations, in [`docs/agario-bot-farm.md`](docs/agario-bot-farm.md).

- **Framing** — 4-byte big-endian length prefix + UTF-8 JSON, over plain TCP. One envelope shape:
  `{"id": <int>, "data": {…}}`.
- **Two ports** — 9000 for bootstrap/auth, 9001 for the live control session.
- **Bootstrap** — sends `{key, region, language, use_length}`; the reply's `server` field is
  **character-reversed** and must be reversed back before use.
- **Server → client ids** — 1000 flat toast (no `data` wrapper) · 1001 auth response · 1002 pong
  (carries remaining subscription seconds and key tier) · 1003 bot-mode change · 1004 default/error
  arm · 1005 key rotation.
- **Client → server ids** — 1001 register · 1002 ping (every 30 s) · 1003 update-settings ·
  1005 key-change request.
- **Keys** — stored in `SharedPreferences` under `USER_AUTH_KEY`; the operator can rotate them
  server-side at any time and the mod accepts the replacement silently.
- **Native layer** — the mod's 1.2 MB native library ships the DobbyHook runtime and hooks a
  Cocos2d-x touch selector; four JNI exports back the Java side.
- **Game protocol (the farm)** — `0xFE` handshake, `0xFF` key seed, `0xF1` server seed,
  `key = DKS ^ EKS`, then everything (opcode byte included) is XOR'd with the rolling 4-byte key.
  `SetTarget` carries **int32** world coordinates.

## Reproducing

**Dependencies**

```powershell
python -m pip install "androguard==4.1.4" "loguru==0.7.3"
```

**Inputs** — the third-party artefacts are deliberately **not** in this repository (they are other
people's copyrighted binaries, and the APK also carries a live credential). Supply them yourself in
`samples/`, or point `AGARIO_SAMPLES_DIR` elsewhere:

```
samples/SharkMod_1.8.8.apk     # the modded build under analysis
```

**Run**

```powershell
$env:AGARIO_SAMPLES_DIR = 'C:\path\to\your\samples'
python scripts\ag16_packetswitch.py      # the verified packet map
python scripts\ag4.py                    # the botManager member list
python scripts\apk_scan.py               # the APK inventory
```

The live-host reachability probe is JavaScript rather than Python:

```bash
npm install ws
node scripts\probe.js                    # DNS → TCP → TLS → WS upgrade, nothing else
```

Generated output lands in `out/`, which is git-ignored.

The scripts read only; nothing here sends traffic to, contacts, or attacks any service.

## What is deliberately not here

The APK, the DEX, the native libraries, the packet captures, the extracted API key, the operator's
endpoints and any live identifiers are **excluded on purpose**. See
[`docs/agario-bot-farm.md` §8](docs/agario-bot-farm.md#8-material-deliberately-excluded-from-this-repository)
for the full list and the reasoning. `.gitignore` enforces the mechanical half.

## Licence

MIT — see [LICENSE](LICENSE).

*Research notes. The game publisher, the mod's operator and the authors of any referenced project
are not affiliated with this work. No access control was bypassed and no service was attacked.*
