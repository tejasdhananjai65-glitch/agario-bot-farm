# Analysis scripts

The investigation, in the order it happened. `ag1.py` … `ag15.py` are the original working scripts;
**the numbering is the chronology, not a ranking**. Several of them are dead ends, and they are kept
as-is because the dead ends are part of the record — each one documents a hypothesis that was tested
and ruled out.

Supporting tools sit alongside them and are named for what they do.

---

## Running them

All scripts need the third-party inputs, which are **not in this repository** (see
[`docs/agario-bot-farm.md` §9](../docs/agario-bot-farm.md#9-material-deliberately-excluded-from-this-repository)).
Drop them into `samples/`, or point `AGARIO_SAMPLES_DIR` at wherever they live:

```
samples/
  SharkMod_1.8.8.apk     # the modded build under analysis
  installed_agar.apk     # the copy pulled off the test device
  classes13.dex          # the DEX inside the APK (optional; read from the APK otherwise)
  engine_arm64.so        # the extracted engine library
```

```powershell
# PowerShell
$env:AGARIO_SAMPLES_DIR = 'C:\path\to\your\samples'
python scripts\ag16_packetswitch.py
```

```bash
# bash
AGARIO_SAMPLES_DIR=/path/to/your/samples python scripts/ag16_packetswitch.py
```

**Dependencies**

```powershell
python -m pip install "androguard==4.1.4" "loguru==0.7.3"
```

`loguru` is used for one thing only: silencing androguard's debug logger (`logger.remove()`).

The second wave's scripts need less: `scripts/protocol/mccourier.py` is **stdlib only**, and
`scripts/cred/verify_refrepo_key.py` additionally needs `pycryptodome`.

**Outputs** are written to `out/` (git-ignored). Nothing a script writes is committed.

---

## The second wave

The first wave analysed the mod's APK. The second wave analysed the **game protocol underneath
it** — the Miniclip mobile agar.io client, which speaks MCCourier over plain TCP. Two subdirectories
hold the tooling:

```
scripts/
  protocol/
    mccourier.py         # the MCCourier codec (stdlib only)
  cred/
    verify_refrepo_key.py# confirms the login key against the captured handshake blobs
```

| Script | Purpose | Input | Output |
|---|---|---|---|
| `protocol/mccourier.py` | The codec for the mobile game's wire protocol: a protobuf-lite wire codec, the `agario.proto.envelope` decoder, a streaming frame reassembler, three front-ends (byte buffer / proxy-log transcript / classic pcap), the frame and message builders, and a minimal blocking TCP client. Also exports the message-name tables. | a capture path, or nothing at all for the builders | stdout |
| `cred/verify_refrepo_key.py` | The ground-truth check that closed the credential question: decrypts each captured `mt=120` handshake blob with the supplied 16-byte key and reports the PKCS#5 padding validity and the login shape id. | the captures + the key | stdout |

### Running the credential check

The login key is **live credential material and is not committed**. The script reads it from one of
two places, and deliberately not from the command line (a process argument is visible to every other
process on the machine):

```powershell
# Option A -- environment variable
$env:AGARIO_LOGIN_KEY = '<the 16 ASCII bytes>'
python scripts\cred\verify_refrepo_key.py

# Option B -- a local file inside the git-ignored samples/ directory
#           samples\login_key.txt, containing the 16 ASCII bytes
python scripts\cred\verify_refrepo_key.py
```

With neither set the script stops and says exactly what to supply — that is the intended behaviour,
not a bug.

The captures are excluded too. Point `AGARIO_CAPTURES_DIR` at the directory that holds them
(default: `captures/`):

```powershell
$env:AGARIO_CAPTURES_DIR = 'C:\path\to\your\captures'
```

---

## The numbered sequence

### Stage 0 — surface the archive

| Script | Purpose | Input | Output |
|---|---|---|---|
| `apk_scan.py` | Overall APK inventory: entry count, top-level directory histogram, 30 largest entries, per-ABI native library counts, asset listing, presence of `AndroidManifest.xml` / `classes.dex` / signing artefacts. | the APK | stdout |
| `apk_scan2.py` | Second pass. Lists `META-INF/`, non-media files under `assets/unpack/`, and greps every asset, every DEX and every native library for a fixed marker list (`botCount`, `partyCode`, `serverUrl`, `controlPort`, `targetUpdateInterval`, `connectionStagger`, `protocolVersion`, `party_id`, `localhost`, `127.0.0.1`, …). | the APK | stdout |
| `manifest_scan.py` | Reads `AndroidManifest.xml` as raw strings, prints odd top-level entries, and scans `classes13.dex` plus two native libraries for URLs, IPv4 literals and domain-shaped tokens. | the APK | stdout |
| `axml.py` | Minimal binary-AXML string-pool parser — decodes the manifest's string pool without androguard, so the manifest strings can be cross-checked against a second parser. | the APK | stdout |

### Stage 1 — find the injected DEX

| Script | Purpose | Input | Output |
|---|---|---|---|
| `ag1.py` | Extracts `classes13.dex` from the APK, loads it with androguard, and looks for a class named `com/android/support/botManager`. Prints the class's fields and methods when found. | the APK | `out/dex_out/classes13.dex` + stdout |
| `ag2.py` | Same hunt, but the class name is matched *without* the `L…;` descriptor wrapper. **Prints nothing** — the DEX descriptor form is `Lcom/android/support/botManager;`. Kept as the record of the first dead end. | the APK | stdout |
| `ag3.py` | Full class inventory of `classes13.dex` (89 classes), then a substring search for `botManager` and a detailed dump of every matching class. This is the script that finds the mod's package. | the APK | stdout |
| `ag4.py` | The definitive `botManager` member list: fields with access flags, descriptors **and initial values**, plus the complete method list. | the APK | stdout |
| `dump_dex13.py` | Standalone DEX string-pool extractor (no androguard). Writes the full string table with the mangled lambda class names filtered out. | the APK | `out/dex13_all.txt` |
| `dexstr.py` | Filtered string search inside one archive member. `python scripts/dexstr.py classes13.dex` for DEX strings, `… lib/arm64-v8a/libMyLibName.so` for ELF ASCII strings; matches a regex covering bot/agar/socket/overlay/hook terms. | the APK + a member name | stdout |
| `dump_so.py` | Extracts printable ASCII strings (min length 4) from every `.so` in the APK into one text file per library per ABI. | the APK | `out/so_strings/*.txt` |
| `filter_so.py` | Cleans one of those dumps down to human-readable strings: drops mangled C++/ELF noise, keeps a printable-and-plausible subset. | `out/so_strings/libMyLibName_arm64-v8a.txt` | stdout |
| `labels.py` | Extracts UI-label-shaped strings (multi-word, mixed case) from two library dumps — how the mod's visible strings were found. | `out/so_strings/` | stdout |

### Stage 2 — protocol-bearing methods

| Script | Purpose | Input | Output |
|---|---|---|---|
| `ag5.py` | Disassembles the nine protocol-bearing methods: `getBackend`, `sendDictionary`, `sendDataWithLength`, `startReceiveThread`, `handlePacket`, `startBots`, `handleAuthResponse`, `startPinger`, `handleBotModeChange`. **The primary source for the framing and handshake findings.** | the APK | stdout |
| `ag6.py` | Disassembles three synthetic lambda classes (`$$ExternalSyntheticLambda0/11/13`). | the APK | stdout |
| `ag7.py` | Inventories all 24 `botManager$$ExternalSyntheticLambda*` classes and their members. The pivot of the sequence: it reveals the lambdas are trampolines. | the APK | stdout |
| `ag8.py` | Targeted lambda bodies by short class name. **Prints nothing** — the split on `$` leaves the trailing `;`, so the names never match. Kept as the record of the second dead end. | the APK | stdout |
| `ag9.py` | The fixed version of `ag8.py`: full class names, with each body labelled by the method it belongs to. | the APK | stdout |
| `ag10.py` | Disassembles the compiler-generated `lambda$…` methods — where the real logic lives — plus `getResponse`. | the APK | stdout |

### Stage 3 — the packet dispatch table

| Script | Purpose | Input | Output |
|---|---|---|---|
| `ag11.py` | Raw walk of `handlePacket` looking for a switch payload. **Fails** with `struct.error` — it reads `size` as `uint32` at `+2` (should be `uint16`) and `first_key` at `+6` (should be `+4`). | the APK | stdout |
| `ag12.py` | Locates the switch by instruction name, then raw-scans for the payload struct. **Fails** the same way; the instruction-offset arithmetic also drifts. | the APK | stdout |
| `ag13.py` | Instruction-accurate payload location. Runs cleanly and reports `packed-switch not located` — it scans for ident `0x0200`, the **sparse**-switch ident, while the code uses a **packed** switch (`0x0100`). | the APK | stdout |
| `ag14.py` | Payload → branch-target map with handler names from a hardcoded `HANDLERS` dictionary. **Fails** with `struct.error`. Its dictionary keys `0x64/0x72/0x80/0x88/0x96` are the *decimal* byte offsets 64/72/80/88/96 written as hex. | the APK | stdout |
| `ag15.py` | The final packet-map printer. Runs cleanly and reports `no packed-switch struct found` — same ident bug as `ag13.py`. **Its intended output is the table reproduced and corrected in `docs/agario-bot-farm.md` §3.5–§3.6.** | the APK | stdout |

### Stage 4 — the corrected decoder

| Script | Purpose | Input | Output |
|---|---|---|---|
| `ag16_packetswitch.py` | **The script to run.** Locates the packed-switch payload through androguard's instruction stream, decodes it with the correct 31t layout (`ident u16`, `size u16`, `first_key i32`, `targets i32[size]`), and resolves every branch target against the instruction stream so the handler name is *read out of the bytecode* rather than assumed. Calibrates the branch base twice — via the switch's own payload pointer and via the uniqueness of the resulting destinations. | the APK | stdout |```
$ python scripts/ag16_packetswitch.py
packed-switch at code unit 26 (byte 52)
payload at code unit 54 (byte 108)
payload ident=0x0100 size=5 first_key=1001
raw branch targets (code units from the switch): [18, 14, 10, 3, 6]

==== PACKET ID -> HANDLER (verified) ====
  1000  -> showToast(message)   [special-cased, flat, no 'data' wrapper]
  1001  -> handleAuthResponse(Lorg/json/JSONObject;)V
  1002  -> handlePong(Lorg/json/JSONObject;)V
  1003  -> handleBotModeChange(Lorg/json/JSONObject;)V
  1004  -> const-string v2, "Unkown Packet Received"
  1005  -> handleKeyChange(Lorg/json/JSONObject;)V
```

---

## Runtime probe

| Script | Purpose | Input | Output |
|---|---|---|---|
| `probe.js` | Read-only reachability probe: DNS → TCP → TLS → WebSocket upgrade, and nothing else. **Opens no game session and sends no spawn.** Used for the results in `docs/agario-bot-farm.md` §6.4. | a host (required) and an optional port | stdout |

```bash
npm install ws
node scripts/probe.js <host>                    # host is required; port defaults to 443
node scripts/probe.js <raw-game-server-ip> 443  # or point it at a raw address
```

The probe ships with **no default host**: live endpoints are not published in this repository
(see [`docs/agario-bot-farm.md` §9](../docs/agario-bot-farm.md#9-material-deliberately-excluded-from-this-repository)),
so you pass the one you want to look at.

A successful TLS handshake followed by a refused WebSocket upgrade is the signature of a CDN / HTTP
front end standing in front of the game socket — not of a blocked network.

---

## Shared helper

### `_paths.py`

Repository-relative path anchors, so a fresh clone reads sensibly instead of pointing at somebody
else's `C:\works` and OneDrive directories.

| Name | Resolves to |
|---|---|
| `REPO_ROOT` | the repository root (the parent of `scripts/`) |
| `SAMPLES_DIR` | `samples/`, or `$AGARIO_SAMPLES_DIR` if set |
| `CAPTURES_DIR` | `captures/`, or `$AGARIO_CAPTURES_DIR` if set |
| `OUT_DIR` | `out/` — all generated output |
| `SHARKMOD_APK` / `INSTALLED_AGAR_APK` | the two APKs |
| `BOT_DEX_FILE` / `ENGINE_SO` | the extracted DEX and engine library |
| `DEX_OUT_DIR` / `SO_STRINGS_DIR` / `DEX13_ALL_FILE` | output locations |
| `LOGIN_KEY_FILE` | `samples/login_key.txt` — the optional local copy of the 16-byte login key. Never committed: `samples/` is git-ignored. |
| `require(path)` | returns the path, or exits with an actionable message naming the expected file |
| `ensure_dir(path)` | creates the directory and returns it |

---

## Notes on running the dead ends

The three scripts that raise `struct.error` (`ag11`, `ag12`, `ag14`) have had **one** change applied:
`m.get_code()` → `m.get_code().get_raw()`. Under androguard 3.x `get_code()` returned the raw bytes;
under 4.x it returns a `DalvikCode` object. Without that change they failed on the API rather than
on their own logic bug.

Their logic is otherwise untouched on purpose — the point of keeping them is to show what was tried.
When you want the packet map, run `ag16_packetswitch.py`.
