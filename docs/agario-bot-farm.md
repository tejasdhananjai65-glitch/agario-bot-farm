# Agario Bot Farm — reverse-engineering notes on the Agar.io mobile bot-farm protocol

**Status:** protocol mapping complete for the mod's control channel; the *mobile* game protocol and
its credential algorithm were recovered in a second wave (§5); the web/desktop live transport is
still blocked.
**Scope:** the control protocol spoken by a third-party "SharkMod" Agar.io-mobile mod, the native
hooking layer underneath it, the sibling self-hosted bot farm that was written against them, and —
from §5 on — the Miniclip mobile game protocol itself (MCCourier) and its login credential.
**Last updated:** 2026-12-06.

Every claim below is followed by the artefact it came from — a script in `scripts/`, a captured log, or
a device observation. Where a conclusion is inferred rather than measured, it says so.

**Reading order.** §1–§4 are the first wave: the mod's control protocol and the native layer.
§5 is the second wave: the game protocol underneath it, the credential, and the corrections that
wave forced on the first. §6–§10 are the runtime evidence, the limits, the next steps, what is
deliberately not published, and the references.

---

## 1. Research goal and scope

### 1.1 Goal

Four questions, in order of priority:

1. **How does a commercial Agar.io-mobile bot-farm mod talk to its operator's server?** What is the
   wire format, what are the packet identifiers, and what does the mod do on the device?
2. **Can the same protocol be reimplemented independently**, so that the farm is self-hosted rather
   than a subscription to somebody else's server?
3. **Where is the remaining blocker?** The sibling farm implements the *game* protocol but has never
   completed a live connection — the question is whether the blocker is engineering or infrastructure.
4. **What does the game protocol underneath the mod actually look like, and can a bot log in?** The
   second wave of research answered this outright (§5).

The answer to (1) and (2) is yes, and this document records the recovered protocol. The answer to (3)
is infrastructure *for the web path* — §7.2 says precisely where — and the second wave showed that
the mobile path was a different protocol altogether (§5.5), with its credential algorithm recovered
rather than reverse-engineered (§5.3).

### 1.2 Scope

**In scope**

- Static analysis of a modded Agar.io-mobile APK: the injected `com.android.support` package and the
  native library that backs it.
- The mod's **control protocol** — the JSON-over-TCP channel between the mod and its operator. This
  is the mod's own protocol, *not* the Agar.io game protocol.
- The sibling **self-hosted bot farm** (Node.js) that reimplements the Agar.io-*desktop* game
  protocol and is verified against a local mock server.
- From §5 on: the **Miniclip mobile game protocol** (MCCourier over plain TCP) — framing, envelope,
  the message table, the login sequence — and the **credential algorithm** that authenticates a
  client to it.
- Device-side observations: reachability probes, TLS/WebSocket behaviour, packet captures.

**Out of scope**

- Cracking, bypassing or attacking Miniclip's servers.
- Reconstructing the mod's native code beyond identifying the hooking framework and the JNI surface.
- Defeating Play Integrity, root detection or any other anti-tamper control. Where these were
  *measured*, the measurement is reported; no bypass is attempted or described.

### 1.3 Terminology

| Term | Meaning in this document |
|---|---|
| **the mod** | The third-party Agar.io-mobile modification whose injected Java package is `com.android.support`. |
| **the operator** | The party operating the mod's backend service. Never named, never contacted by this research. |
| **the game protocol** | Agar.io-mobile's own client↔server protocol (v23). Reimplemented by the sibling farm. |
| **the control protocol** | The mod↔operator protocol recovered here. Length-prefixed JSON over plain TCP. |
| **the farm** | The sibling self-hosted Node.js bot farm that the control-protocol findings informed. |

### 1.4 Why this is interesting to peers

The mod is a *client-side* bot farm, and that shapes everything. Its Java layer never speaks the game
protocol: it relays the player's touch input to the operator, and the operator's server drives real
logged-in game accounts. From the game server's point of view those are ordinary human players,
because they are real accounts driven by someone else's server. The protocol recovered below is
therefore **not** a game-bot protocol — it is a *remote-input* protocol, and it is much simpler.

---

## 2. Material and toolchain

### 2.1 Artefacts analysed

These are third-party binaries and are **not redistributed** in this repository. They are listed by
name and size only; see §9.

| Artefact | Size | What it is |
|---|---|---|
| `SharkMod_1.8.8.apk` | 145,137,219 B (138.4 MiB) | The modded build under analysis. 3,695 zip entries (`apk_scan.py`). |
| `installed_agar.apk` | 145,137,219 B (138.4 MiB) | The copy pulled off the test device. **Byte-identical** to the above (equal SHA-256), so the device was running the modded build, not the stock client. |
| `classes13.dex` | 110,316 B | The DEX inside the APK carrying the injected package. 89 classes, 1,610 strings (`ag3.py`, `dexstr.py`). |
| `engine_arm64.so` | 37,372,616 B (35.6 MiB) | Extracted `lib/arm64-v8a/libgame-AGM-GooglePlay-Gold-Release-Module-851.so` — the obfuscated Cocos2d-x engine. |
| `libMyLibName.so` | 1,248,424 B | The mod's own native library (inside the APK). Carries the DobbyHook runtime and the JNI entry points. |

The APK ships 13 application DEX files plus one asset DEX (`classes12.dex` is 2,388 B;
`classes13.dex` is the last application DEX and the second-smallest after `classes12.dex` at
2,388 B — consistent with it being appended by the mod build) (`apk_scan2.py`).
`classes13.dex` is the only one containing the marker `SharkMod` (`apk_scan2.py`), and it is the only
one containing the `com.android.support.*` classes (`dump_dex13.py`).

### 2.2 Toolchain

| Tool | Version | Used for |
|---|---|---|
| Python | 3.12.10 | All static analysis. |
| androguard | 4.1.4 | `androguard.core.dex.DEX` — DEX parsing, class/method/field enumeration, instruction disassembly, raw `code_item` access. |
| loguru | 0.7.3 | Used only to silence androguard's debug logger (`logger.remove()`), not for logging. |
| Node.js | — | The sibling farm: `ws`, `lz4js`, `socks-proxy-agent`, `https-proxy-agent`. |
| adb + emulator | — | Device-side traffic capture and the live-host reachability probe. |
| `readelf`-equivalent | — | ELF dynamic symbol table of `engine_arm64.so` (`_dynsyms.txt`, 98 symbols). |

The mod's own DEX was produced by **D8 8.13.19** in debug mode (`~~D8{"backend":"dex",
"compilation-mode":"debug","has-checksums":true,"min-api":21,"version":"8.13.19"}`, found in the
`classes13.dex` string pool). Debug mode matters: it means the DEX carries line-number and local-
variable metadata, which is what made the class inventory in §3.2 so cheap.

### 2.3 How the scripts are organised

`scripts/` holds the investigation in the order it happened. `ag1.py` … `ag15.py` are the original
working scripts; the numbering is the chronology, not a ranking. Supporting tools (`apk_scan.py`,
`axml.py`, `dexstr.py`, …) sit alongside them. `ag16_packetswitch.py` is new: it is the corrected
replacement for the broken payload scan in `ag11.py`–`ag15.py`, and §3.6 explains what was wrong.

Every script reads its inputs through `scripts/_paths.py`, which anchors paths to the repository root
instead of the absolute paths the originals hardcoded.

The second wave (§5) added two subdirectories, because the two pieces of work have different shapes:

| Path | What it is |
|---|---|
| `scripts/protocol/mccourier.py` | the MCCourier codec — stdlib only, decodes and rebuilds the mobile game's frames |
| `scripts/cred/verify_refrepo_key.py` | the ground-truth check that confirms the login key against the captured handshake blobs |

### 2.4 The second wave's material

Like the first wave's, none of it is committed:

| Material | What it is |
|---|---|
| the packet captures (three login captures, the arena captures) | raw traffic, including guest tokens, device identifiers and session keys |
| the proxy transcript | ~33 MB of timestamped client→server and server→client frames |
| the modded client build and its engine library | the same third-party artefacts as §2.1 |
| a public third-party bot-farm repository | the reference implementation the credential algorithm was recovered from — read only, never vendored |

§9 lists exactly what was withheld from each of them.

---

## 3. Staged progression of the investigation

### 3.1 Stage 0 — APK surface scan

`apk_scan.py` and `apk_scan2.py` establish the shape of the target before anything is disassembled:
3,695 zip entries, 13 application DEX files, per-ABI native libraries, and the presence of
`AndroidManifest.xml`, `classes.dex` and the signing artefacts. `apk_scan2.py` additionally greps the
whole archive for a fixed marker list (`botCount`, `partyCode`, `serverUrl`, `controlPort`,
`targetUpdateInterval`, `connectionStagger`, `protocolVersion`, `party_id`, `localhost`, …).

That marker sweep is what split the archive in two:

- `classes.dex`, `classes2/3/5/9/10/11.dex` contain `protocolVersion` and loopback literals —
  ordinary framework and game code.
- `classes6.dex` contains `party_id`; `classes13.dex` contains `SharkMod`; and the **engine** library
  itself contains `partyCode` and `localhost` (`apk_scan2.py`).

The last one is the important observation and it is easy to miss: the game engine library — a
37 MB binary that is supposedly the game, not the mod — contains party-handling strings. The mod is
not confined to the Java layer.

`manifest_scan.py` reads `AndroidManifest.xml` and scans the mod's artefacts for URLs, IPs and
hostnames. `axml.py` parses the binary AXML string pool directly, without androguard, because the
manifest strings are useful when you cannot trust the manifest parser to agree with you.

### 3.2 Stage 1 — locating the injected DEX

`ag1.py` … `ag4.py` are the "find the mod" stage, and they show the search narrowing:

1. `ag1.py` extracts `classes13.dex` from the APK and loads it with androguard, then hunts for a
   class named `com/android/support/botManager`. The first attempt uses the descriptor *without* the
   `L…;` wrapper and therefore matches nothing.
2. `ag2.py` repeats the hunt with `com/android/support/botManager` (slashes, still no `L`/`;`) — also
   nothing. This script is a **dead end by construction** and is kept because the dead end is the
   point: the DEX type descriptor form is `Lcom/android/support/botManager;`.
3. `ag3.py` dumps the complete class inventory (89 classes) and then greps for `botManager` as a
   substring, which succeeds. The inventory shows the mod injected a whole package, not one class:
   `Launcher`, `Main`, `MainActivity`, `Menu` (22 numbered inner classes plus 14 anonymous ones),
   `Preferences`, `DialogHelper`, `CrashHandler`, `botManager` (24 desugared lambda classes),
   `centerTapArea`, `floatingButton`, `toggleButton`.
4. `ag4.py` repeats the dump using the correct descriptor and adds field *initial values*, which is
   where the first non-trivial artefact appears: `CHANGE_KEY_TITLE = "Change Key"`.

### 3.3 Stage 2 — mapping the `botManager` class

`ag4.py` gives the definitive member list of `com.android.support.botManager`, and it is the
skeleton of everything in §4:

**Fields** (`ag4.py`): `sharedManager` (static singleton), `socket` (`java.net.Socket`),
`host` / `bHost` (`String`), `gameMode`, `isConnected`, `isSpecialKey`, `isTempFarming`,
`changeThread`, `pingThread`, `receiveThread`, and four UI widgets (`botButton`, `timeLabel`,
`keyTypeLabel`, plus one more).

**Methods** (`ag4.py`): the protocol-bearing set is
`getBackend`, `getResponse`, `sendDictionary`, `sendDataWithLength`, `handlePacket`,
`handleAuthResponse`, `handlePong`, `handleBotModeChange`, `handleKeyChange`, `handleError`,
`handleInvalidKey`, `sendKeyChange`, `confirmKeyChange`, `startBots`, `startReceiveThread`,
`startPinger`, `startChangeListener`, `stopBots`, `applyChanges`, `getSavedKey`, `setKey`,
`copyKey`, `copyText`, `sha256Hex`, `showToast`, `showAlert`, `openDomain`.

Four **native** methods are declared on the same class (`ag4.py`): `nativeGetBotConfig()`,
`nativeShouldTempFarm()`, and — from the neighbouring classes — `nativeSetButtonState()` and
`nativeCenterTapCallback()`. The JNI implementations live in `libMyLibName.so` (§4.8).

### 3.4 Stage 3 — protocol-bearing methods and thread bodies

`ag5.py` disassembles the nine methods that matter, `ag6.py`/`ag7.py`/`ag8.py`/`ag9.py` chase the
**desugared lambda classes**, and `ag10.py` reaches the compiler-generated `lambda$…` methods.

`ag7.py` is the pivot of this stage. It shows that D8 moved every lambda body into a synthetic class
`botManager$$ExternalSyntheticLambda0` … `$$ExternalSyntheticLambda23`. Each of those classes holds a
`run()` that is a *one-line trampoline* into a `lambda$…` method on `botManager` itself. That is why
`ag6.py`, `ag8.py` and `ag9.py` — which print the synthetic classes' bodies — produce almost nothing:
the bodies are trampolines. `ag9.py` fixes the class-name matching (the trailing `;` matters) and
`ag10.py` goes straight to the `lambda$…` methods, where the real logic is.

Two further dead ends are preserved deliberately:

- `ag2.py` and `ag8.py` print nothing, for the descriptor-matching reasons given in §3.2 and above.
- `ag5.py` uses `m.get_instructions_idx()`, which works; `ag11.py`/`ag12.py` used
  `m.get_code()` directly and hit an androguard API change (see §7.4).

### 3.5 Stage 4 — recovering the packet dispatch table

`ag11.py` → `ag15.py` are five attempts at one question: *which server packet id maps to which
handler?* The method is `botManager.handlePacket(JSONObject)`.

`ag14.py` and `ag15.py` carry the intended answer as a hardcoded dictionary:

```python
HANDLERS = {
    0x64: 'handleKeyChange',
    0x72: 'handleBotModeChange',
    0x80: 'handlePong',
    0x88: 'handleAuthResponse',
    0x96: 'handleError("Unkown Packet Received")',
}
```

which `ag15.py` is written to print as:

```
==== SERVER -> CLIENT PACKET MAP ====
  1000  -> showToast(message)          [flat, no 'data' wrapper]
  1001  -> handleKeyChange
  1002  -> handleBotModeChange
  1003  -> handlePong
  1004  -> handleAuthResponse
  1005  -> handleError("Unkown Packet Received")
```

This is the mapping this document is required to fold in, and it is cited here as `scripts/ag15.py`.

**It is wrong, in two independent ways.** §3.6 explains both, and `scripts/ag16_packetswitch.py`
reproduces the corrected table.

### 3.6 Stage 5 — verifying the dispatch table

The bug in `ag11.py`–`ag15.py` is a single wrong constant, and it is worth stating precisely because
it is a common trap.

Dalvik has two switch payload formats, distinguished by a 16-bit *ident*:

| Format | ident | Layout |
|---|---|---|
| `packed-switch-payload` | `0x0100` | `ident u16`, `size u16`, `first_key i32`, `targets i32[size]` |
| `sparse-switch-payload` | `0x0200` | `ident u16`, `size u16`, `keys i32[size]`, `targets i32[size]` |

`ag11.py`, `ag12.py`, `ag13.py` and `ag15.py` all scan for **`0x0200`** — the *sparse* ident — while
the method actually uses a **packed** switch. The scan therefore never matches, and running the
scripts today confirms it:

```
$ python scripts/ag15.py
raw len: 165
no packed-switch struct found
```

Three further defects follow from the same confusion:

1. `size` is read as `uint32` at `+2` instead of `uint16` at `+2`; the resulting value is garbage
   (in `ag14.py` it is 73,924,664, which is what produces the `struct.error`).
2. `first_key` is read at `+6` instead of `+4`.
3. The `HANDLERS` dictionary keys `0x64`, `0x72`, `0x80`, `0x88`, `0x96` are the **decimal** byte
   offsets 64, 72, 80, 88, 96 written as hex literals. They are the source order of the handler call
   sites, not the payload's target values — so even with a working scan, every lookup would have
   fallen through to `hex(t)` and printed unresolved offsets.

`scripts/ag16_packetswitch.py` fixes all of it, and — importantly — **derives** the handler names
instead of assuming them. It locates the payload through androguard's instruction stream, decodes
it with the correct 31t layout, and resolves every branch target back to the instruction at that
address, reading the invoked method out of the bytecode.

The branch base is calibrated twice rather than assumed:

- The `packed-switch` instruction's own payload pointer is `+0x1c` code units; the switch sits at
  code unit 26, so the payload lands at code unit 54 — which is exactly where androguard reports the
  `packed-switch-payload` instruction (byte 108). The payload pointer therefore uses the same
  "relative to the switch instruction" convention as the branch targets.
- With base = 26, all five targets land on real instruction boundaries, one per distinct
  destination, and they are exactly the five meaningful destinations in the method. No other base
  produces that: base 0 puts a target in the middle of a `const-string`, and bases 2, 32 and 54
  produce collisions or out-of-range addresses.

Result (`scripts/ag16_packetswitch.py`):

```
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

The discrepancy against `ag15.py` is a **rotation of the first four entries**, not a random shuffle:
`ag15.py` associates the handler *call sites* correctly but assumes the packet keys ascend in
source order, whereas the payload's target array is `[18, 14, 10, 3, 6]` — descending for the first
three, then the default branch, then `handleKeyChange`. The corrected table is §4.5.

---

## 4. Findings

### 4.1 The mod's Java layer never speaks the game protocol

This is the central architectural finding, and it is visible in the class inventory (§3.2) and the
native library (§4.8). The mod's `com.android.support` package contains a socket client, a JSON
framing layer, a key store and an overlay — but no game-protocol code, no world model, no cell
handling. The game engine, by contrast, is a stock Miniclip Cocos2d-x binary.

The mod hooks the engine's touch handler and forwards coordinates; the operator's server owns the
game accounts. §4.8 gives the hook evidence.

### 4.2 Framing: 4-byte big-endian length + UTF-8 JSON

`sendDataWithLength(String, Socket)` is the only write path (`ag5.py`, `ag10.py`):

```
getBytes(UTF_8)                       -> payload
ByteBuffer.allocate(len + 4)
  .order(ByteOrder.BIG_ENDIAN)
  .putInt(len)                        -> 4-byte big-endian length prefix
  .put(payload)                       -> UTF-8 JSON
socket.getOutputStream().write(buf); flush()
```

`getResponse(InputStream)` is the only read path (`ag5.py`) and is the mirror image:

```
readNBytes(4)  -> ByteBuffer.wrap(...).getInt()   (big-endian by default)
readNBytes(len) -> payload
```

`sendDictionary(JSONObject, int)` wraps a payload into the envelope (`ag5.py`):

```json
{ "id": <int>, "data": { ... } }
```

So the whole control protocol is: length-prefixed JSON, one envelope shape, two TCP ports.

### 4.3 The bootstrap handshake (port 9000)

`getBackend()` (`ag5.py`) does the following, in order:

1. Open a plain TCP `Socket` to `bHost` **port 9000**, `connect(addr, 0)` — no timeout.
2. Take a configuration object from the native layer (`nativeGetBotConfig()`), which supplies
   `region`, `mode`, `party`, `seperate_party`, `name`, `multi_mode`, `target_uid`, `use_length`.
3. Send this JSON as the bootstrap body:

   ```json
   { "key": "<saved key>", "region": "<region>", "language": 1, "use_length": 1 }
   ```

   `key` comes from `getSavedKey()`; `language` and `use_length` are literal `1`.
4. Read the reply and parse it:

   ```json
   { "success": <bool>, "reason": "<string>", "server": "<string>" }
   ```

5. If `success` is false → `handleInvalidKey(reason)` → an alert dialog offering to open the
   operator's purchase page, then `stopBots(false)`.
6. If `success` is true → the `server` value is **character-reversed** before use:
   `new StringBuilder(server).reverse().toString()`. This is a deliberate, if trivial, obfuscation of
   the control host, and it is the single most distinctive quirk of the protocol.

**The key.** `getSavedKey()` reads `USER_AUTH_KEY` from the app's `SharedPreferences`
(`<packageName>_preferences`). An API key extracted from the APK is used to reach one endpoint — the
operator's bootstrap service — and the key itself is never written into this repository (§9).
The key is *not* a game-server credential: it authenticates the mod to the operator.

### 4.4 The live control session (port 9001)

`lambda$startBots$0` (`ag10.py`) runs on its own thread, launched by `startBots()`:

1. Guard: the game mode must not be `menu`, and the party must not be `unknown`. Otherwise the mod
   toasts *"Please enter a match and join a party before starting bots"* and calls `stopBots(false)`.
   **The mod will not operate outside a live party** — it needs a real match to harvest context from.
2. `getBackend()` → the reversed control host.
3. Open a TCP socket to that host on **port 9001**.
4. Send packet **1001** with:

   ```json
   { "key": "<key>", "seperate_party": <bool>, "settings": { ...native config... } }
   ```

   `seperate_party` comes from the native config (note the misspelling — it is in the APK).
5. `startReceiveThread()` — the read loop.

`lambda$startReceiveThread$11` (`ag10.py`) is the read loop: `getResponse()` → UTF-8 → `JSONObject`
→ `handlePacket()`, looping while the socket is open and `isConnected` is set. On a socket error it
clears `isConnected` and returns; `stopBots(true)` is called on the non-exception path.

`lambda$startPinger$13` (`ag10.py`) sends packet **1002** with `{"type": "ping"}` every
**30 000 ms** while the socket is open and connected. The pinger is only started *after* a
successful auth response (`handleAuthResponse` → `startPinger()`), so the session is
bootstrap → register → authenticate → ping.

`lambda$startChangeListener$12` (`ag10.py`) polls `nativeShouldTempFarm()` every **500 ms** and
calls `applyChanges()` whenever the value changes.

### 4.5 Server → client packet map (verified)

The verified dispatch table, from `scripts/ag16_packetswitch.py` (and the `ag15.py` table it
corrects, cited in §3.5):

| id | Payload shape | Handler | Source |
|---|---|---|---|
| 1000 | flat — top-level `message`, **no `data` wrapper** | `showToast(message)` | `ag16_packetswitch.py`; special case at byte 16–38 of `handlePacket` |
| 1001 | `data` object | `handleAuthResponse(data)` | `ag16_packetswitch.py`, branch target byte 88 |
| 1002 | `data` object | `handlePong(data)` | `ag16_packetswitch.py`, branch target byte 80 |
| 1003 | `data` object | `handleBotModeChange(data)` | `ag16_packetswitch.py`, branch target byte 72 |
| 1004 | `data` object | default branch → `handleError("Unkown Packet Received")` | `ag16_packetswitch.py`, branch target byte 58 |
| 1005 | `data` object | `handleKeyChange(data)` | `ag16_packetswitch.py`, branch target byte 64 |

The literal `"Unkown Packet Received"` (sic) is the string constant at byte 58, and it is the
default arm — id 1004 is the operator's "you sent something I don't understand" signal.

Handler behaviour, from `ag5.py` and `ag10.py`:

- **`handleAuthResponse`** reads `status` (int; `0` = success) and `message` (string) from `data`.
  On success: `startPinger()`, `startChangeListener()`, the button becomes **"Stop Bots"**, and
  `message` is toasted. On failure: `stopBots(false)` and `handleInvalidKey(message)`.
- **`handlePong`** reads `remaining_seconds` (int) and `key_type` (int). `key_type == 2` means
  *Special*, anything else *Normal*; it updates the key-type label and formats the remaining time
  into the time label. So the pong is a **lease renewal**: it carries the subscription's remaining
  time and the key's tier.
- **`handleBotModeChange`** just toasts *"Bot mode changed successfully"*.
- **`handleKeyChange`** reads `new_key` from `data`, writes it to `SharedPreferences` under
  `USER_AUTH_KEY`, and copies it to the clipboard with the toast *"Key changed and copied to
  clipboard!"*. This is **server-initiated key rotation**: the operator can invalidate the user's key
  at any moment, and the mod accepts the replacement without asking.
- **`handleError`** shows an alert and calls `stopBots(false)`.

### 4.6 Client → server packet ids

The reverse direction uses the same `{"id": N, "data": {...}}` envelope, built by `sendDictionary`
(`ag5.py`, `ag10.py`):

| id | `data` payload | Sent by | Trigger |
|---|---|---|---|
| 1001 | `{key, seperate_party, settings}` | `lambda$startBots$0` | Register, immediately after the port-9001 connect. |
| 1002 | `{type: "ping"}` | `lambda$startPinger$13` | Every 30 s while connected. |
| 1003 | `{type: "update_settings", name, mode, multi_mode, ignore_viruses}` | `lambda$applyChanges$2` | Whenever `nativeShouldTempFarm()` flips, or on demand. |
| 1005 | `{verifier: sha256Hex(target_uid)}` | `lambda$sendKeyChange$10` | User confirms the "Change Key" dialog. |

Note that the numeric space is shared but the meanings are not: client **1001** is *register*, server
**1001** is *auth response*. A reimplementation must keep the two directions separate.

`applyChanges` is worth a note (`ag10.py`): when temporary farming is enabled it sums the values of
the native `multi_mode` map and sends that total as `farm`, which is how the client tells the
operator how many bots to run.

### 4.7 Key lifecycle

Three separate flows, and they are easy to conflate:

1. **Use** — `getSavedKey()` reads `USER_AUTH_KEY` from `SharedPreferences` and sends it in the
   bootstrap (§4.3) and the register packet (§4.4).
2. **Change** — `changeKey` → `confirmKeyChange` → `sendKeyChange` → thread → `lambda$sendKeyChange$10`
   sends id 1005 with `verifier = sha256Hex(target_uid)`. `target_uid` comes from the native config,
   so the request is bound to the device/account the native layer knows about.
3. **Rotate** — the operator pushes id 1005 (server→client) with `new_key`; the mod stores it and
   copies it to the clipboard. The old key stops working immediately — the APK's own dialog says so:
   *"A new key will be issued for this account and copied to your clipboard. Your current key stops
   working straight away."*

`sha256Hex` is the mod's own hash helper, used to derive `verifier` from `target_uid` rather than
sending `target_uid` in the clear.

### 4.8 The native layer: DobbyHook and the JNI surface

`libMyLibName.so` (1,248,424 B) is the mod's native library. `dump_so.py` extracts printable strings
from every `.so` in the APK; `filter_so.py` and `labels.py` clean them up. The results
(`out/so_strings/libMyLibName_arm64-v8a.txt`, 7,008 raw strings) show:

- **DobbyHook** — all six runtime entry points are present: `DobbyHook`, `DobbyInstrument`,
  `DobbyDestroy`, `DobbyCodePatch`, `DobbySymbolResolver`, `DobbyGetVersion`. This is an
  inline-hooking framework, used to patch the engine's method dispatch at runtime.
- **The hooked selector** — the string `onTouchesBegan:original:` is present. This is a
  Cocos2d-x touch-handler selector, and the `:original:` suffix is DobbyHook's convention for
  naming the un-hooked entry point. This is the mod's input tap.
- **The JNI surface** — exactly four exported JNI symbols, matching the four `native` methods
  declared across the injected classes (`ag4.py`):

  | JNI symbol | Java counterpart |
  |---|---|
  | `Java_com_android_support_botManager_nativeGetBotConfig` | `botManager.nativeGetBotConfig()` |
  | `Java_com_android_support_botManager_nativeShouldTempFarm` | `botManager.nativeShouldTempFarm()` |
  | `Java_com_android_support_floatingButton_nativeSetButtonState` | `floatingButton.nativeSetButtonState()` |
  | `Java_com_android_support_centerTapArea_nativeCenterTapCallback` | `centerTapArea.nativeCenterTapCallback()` |

  `nativeGetBotConfig()` returning a `JSONObject` is the mechanism behind every config field the
  Java layer reads (§4.3): the Java side cannot produce the config on its own.

By contrast, the engine library's dynamic symbol table is uninteresting: all 98 exported symbols in
`_dynsyms.txt` are graphics and text-rendering internals (`glad_*`, `hb_*`, `GLAD_*`, plus
`cff_builder_funcs`, `ps_table_funcs`, `afm_parser_funcs`, `t1_decoder_funcs`). The game's logic
exports nothing useful — the engine is statically linked and stripped of meaningful symbols, which is
consistent with a deliberate obfuscation posture.

### 4.9 The game protocol implemented by the sibling farm

Distinct from everything above: this is the farm's own reimplementation of the Agar.io-**desktop**
game protocol, verified against a local mock server.

> **Correction from the second wave (§5.5).** This protocol was originally described here as
> "Agar.io-mobile's game protocol". It is not. The mobile client speaks **MCCourier** over plain
> TCP — different framing, different handshake, different ports, no XOR and no WebSocket. The
> protocol below is the **web/desktop** agar.io protocol, the one the
> [AgarProtocol](https://github.com/AgarExposer/AgarProtocol) reference documents. The farm
> implements it correctly; it simply cannot speak to the mobile realm.

Connection sequence, from the farm's `src/protocol.js` and `src/crypto.js`:

| Step | Direction | Packet |
|---|---|---|
| 1 | → | `0xFE` + uint32 protocol version (**23**) |
| 2 | → | `0xFF` + int32 EKS (a random seed the client chooses) |
| 3 | ← | `0xF1` + int32 DKS (the server's seed) |
| 4 | | derive `key = DKS ^ EKS` |
| 5 | → | `0x00` + UTF-16LE nickname (spawn) |
| 6 | ← | `0x40` world border, `0x20` own cell id |
| 7 | → | `0x10` set-target packets, every 50 ms |

Steps 1–3 are cleartext. **Everything after step 4 is XOR'd with the 4-byte rolling key, including
the opcode byte** — treating the opcode as plaintext desynchronises every subsequent packet, which
was the single most common source of bugs during development.

`SetTarget` (`0x10`) is `uint8 opcode, int32 x, int32 y, int32 integrity`. Coordinates are **int32
world units**, not floats. The trailing field carries the cipher key once it is known and `0`
beforehand.

Large world updates arrive wrapped: `0xFF`, `uint32` decompressed length, LZ4 block. A world update
body is `uint16` eat-count, then `[uint32 eaterId, uint32 victimId] × eatCount`, then node records
terminated by a cell id of `0` (`uint32 cellId, int32 x, int32 y, uint16 radius, uint8 flags`, with
flag-gated colour / skin / name strings), then `uint16` remove-count and `[uint32 cellId] × count`.

---

## 5. Second wave — the mobile game protocol (MCCourier)

The first wave answered *"what does the mod talk to its operator with"*. This section answers the
question that sat underneath it — **what does the game itself speak?** — and, as a consequence, why
the credential had been the blocker.

Three documents carry the detail:

| Document | Covers |
|---|---|
| [`docs/protocol-mccourier.md`](protocol-mccourier.md) | the wire protocol: framing, envelope, the full message table, the login sequence, steering |
| [`docs/credentials.md`](credentials.md) | the credential: cipher, plaintext shapes, the base64/CRLF convention, the evidence, the ruled-out hypotheses |
| [`docs/reference-repo-analysis.md`](reference-repo-analysis.md) | the third-party implementation the algorithm was recovered from, and a security note about it |

### 5.1 The mobile game socket is plain TCP

The mobile client does not use TLS and does not use WebSocket. It speaks **MCCourier**, a
protobuf-lite protocol, over **plain TCP**:

```
 0       4
 +-------+----------------------------------------+
 | len   | body (exactly `len` bytes)             |
 +-------+----------------------------------------+
   uint32 big-endian
```

The body is an `agario.proto.envelope`; the request inside it is an `agario.proto.req` whose
**field 109 carries the message id**. The client connects to the bootstrap host on **port 9000**,
then to the arena host on **port 9001** — and the arena address is handed out by the server in the
bootstrap reply, never hard-coded.

There is **no transport cipher**. The one thing that looks like compression (`content type 1`) is
zlib. The only opaque material in the entire protocol is two blobs: the server's handshake blob and
the client's credential.

**Why this matters for §7.2.** The first wave's blocker was TLS-stack fingerprinting on a
CDN-fronted WebSocket endpoint. That measurement is sound *for the path it was taken on* — but the
mobile client never performs a TLS handshake with the game at all. So the fingerprinting conclusion
does not transfer to the mobile path, and the question there was never "how do we look like Chrome".
It was "which protocol are we speaking".

### 5.2 The login sequence

The whole exchange, end to end:

```
  C->S  70   ping                       {f58{f2:0}}
  C->S 119   handshake request          {f111{}}
  S->C 120   handshake blob             {f112{f1:<base64>}}   -> decrypt -> shape id
  C->S  51   login request              {f85{f1:<credential>}}
  S->C  42   login response
  C->S  23   ack
  C->S  27   client config / party code {f99{...}}
  C->S 110   feature flags              {f96{f1:13, f2:""}}
  S->C  33   arena redirect             {f39{f1: bearer, f2: host, f3: port}}
```

Then a **second socket** to the arena: message 40 presents the bearer, message 50 steers every tick,
message 90 streams the arena state back.

Two details in that chain are the kind that only survive contact with a live server:

- **The credential is minted between messages 119 and 51.** The server's `mt=120` blob does not
  carry a key — it carries the **shape id** that the login plaintext must use. Answer with the wrong
  shape and the server says nothing at all.
- **Only `f1` of the arena redirect's field 39 works as a bearer.** The 157-character persist token
  in that slot is refused with `mt=97 {f108{f1:2}}` and the connection is closed.

### 5.3 The credential is solved

The credential is not a token, not a hash and not a negotiated session key. It is:

```
blob       = AES-128-CBC-PKCS5( key, iv, plaintext )
             where key = the 16-byte STATIC login key recovered from the client
                   iv   = a fresh random 16 bytes, prepended to the ciphertext
credential = base64(IV || ciphertext)  with a literal CRLF inserted at
             character index |IV||ciphertext|   -- 48 for a guest ticket,
                                                  208 for an account ticket
```

and the plaintext is a small `login_request` protobuf whose **outer field number** selects the
shape — `v1`, `v4`, `v6` and the account/Facebook variants — matching the id the handshake blob
named.

**The key is a static constant, not a derivation.** The client's environment configuration carries
it under the property name `protoEncryptionSecret`, and it goes straight to `SecretKeySpec` with no
KDF in between. That is why the long PBKDF2 hunt was a dead end: `deriveKey` / `PBKDF2WithHmacSHA1`
*does* exist in the client, but it is the HMAC-SHA1 path (`keyLength = 20`) and the credential path
never calls it.

**The evidence.** PKCS#5 padding validity lives in the *last* ciphertext block, so it is independent
of the IV — one decryption per candidate key tests it against every IV at once. Two independent
captured ciphertexts both decrypting to valid padding under the same key is a **~1-in-65,536**
coincidence, and every captured credential additionally re-mints **byte for byte identically**. The
reproducible part is [`scripts/cred/verify_refrepo_key.py`](../scripts/cred/verify_refrepo_key.py).

**The key is not in this repository.** It is live credential material: it is read from
`AGARIO_LOGIN_KEY` or from an untracked file in `samples/`, never printed and never committed. See
[`docs/credentials.md` §8](credentials.md#8-re-deriving-the-key).

### 5.4 The steering field order was wrong — and is now fixed

The steering frame is message 50, field 53. The first version of the codec had its two components
swapped:

```
mt=50  { f53 { f2: Y, f3: X } }      <- field 2 is VERTICAL, field 3 is HORIZONTAL
```

The symptom is nasty rather than obvious: the frames still parse, still carry two plausible unit
floats, and still look like steering. A bot built on the swapped codec moves *correctly* on the
axes and at **90° to where it is aiming**. The public reference implementation settles the question,
and `mccourier.build_steer(dx, dy)` now puts `dy` in field 2 and `dx` in field 3. Full account:
[`docs/credentials.md` §7](credentials.md#7-the-steering-correction).

### 5.5 What this contradicts in the first wave

Four things in the sections above do not survive the second wave. They are listed here rather than
silently edited.

1. **The transport blocker does not apply to the mobile path.** §6.4 measured a CDN-fronted
   WebSocket endpoint and §7.2 concluded the blocker was TLS-stack fingerprinting. That remains true
   *of the web path*. The mobile client uses plain TCP (§5.1), so it is not the mobile client's
   blocker.
2. **The sibling farm implements the desktop protocol, not the mobile one.** §4.9 describes the
   farm's XOR / `0xFE`-handshake / LZ4 protocol as "Agar.io-mobile's *game* protocol". It is not:
   the mobile client speaks MCCourier — different framing, different handshake, different ports, no
   XOR, no WebSocket. The farm implements the **desktop/web** agar.io protocol (the one the
   [AgarProtocol](https://github.com/AgarExposer/AgarProtocol) reference documents). It is a good
   implementation of *that* protocol, and it will never speak to the mobile realm.
3. **"Mobile may require an auth token beyond the nickname" (§7.3) is answered.** The mobile
   authentication is the `mt=51` credential — a 66-byte guest ticket — and not a desktop auth
   packet. See §5.3.
4. **Ports 9000 and 9001 appear twice.** The mod's control channel uses them (§4.3, §4.4) and the
   mobile game protocol uses them too (§5.1). Different hosts, completely different framing, and no
   shared code. The coincidence is worth recording; whether it is deliberate mimicry is
   **unverified**.

### 5.6 What is still open on the mobile path

- **No fresh live guest login has been completed.** The algorithm is confirmed offline against
  captured ciphertexts, but the logins attempted against the live matchmaker were refused — the
  captured persist tokens are long expired, and the shape has to be the one the server asked for.
  The reference implementation's own rule is that a fresh guest is accepted only when the server
  asks for shape 3, answered with the empty "v6" ticket.
- **Feed and split message ids are still unknown.** Neither appears as a distinct client→server
  message in the capture corpus.
- **The arena-state field semantics are still unmapped.** The schema is protobuf-lite without
  descriptors, so field numbers cannot be resolved to names from the binary.

---

## 6. Runtime phenomena

The logs quoted in this section — `boot.log`, `boot.err`, `mock.log`, `_hog.log`, `_dynsyms.txt` —
were produced on the research machine by the scripts and the sibling project. They are quoted inline
here rather than committed, because `.gitignore` excludes `*.log` / `*.err` and because the ELF
symbol dump and the captures are machine-local artefacts. Every line quoted below is verbatim except
where an ellipsis (`…`) elides a value that is not relevant to the finding.

### 6.1 Local farm boot — `boot.log`, `boot.err`

The farm's own startup log:

```
Agar.io Bot Farm — v23 Protocol
WebSocket feeder bot controller

Default bot count: 30
Target update interval: 50ms
Respawn delay: 500ms
Connection stagger: 200ms
Ready — connect your controller to start botting
[Server] Control server listening on ws://0.0.0.0:3000
[Server] Waiting for controller connection...
[WebUI] Web UI available at http://0.0.0.0:8080
```

`boot.err` holds one warning: `No proxies configured — all bots will use direct connection`.

Two things worth noting. The defaults (30 bots, 50 ms target interval, 500 ms respawn, 200 ms
connection stagger) are the farm's own defaults from `config.json`, not the mod's. And both servers
bind `0.0.0.0` with **no authentication** — anything that can reach port 8080 can drive the farm.
That is a deliberate LAN-only posture, but it is a real exposure if the host is ever reachable from
outside.

The DNS override to public resolvers is also visible in `boot.log`; it exists because the local
resolver refuses the game's domain (§6.4).

### 6.2 Mock-server trace — `mock.log`

`mock.log` is the strongest positive evidence in the repository. Against the local mock server:

```
[mock] listening on ws://127.0.0.1:8099
[mock] upgrade headers: host=… origin=https://m.agar.io ua=…
[mock] handshake proto=v23
[mock] EKS=0x… → key=0x…
[mock] SPAWN "Feed1" → cell 1000
[mock] target #1 → (0, 0) integrity=0x…  [integrity OK]
…
[mock] Feed1 disconnected — {"targets":49,"splits":0,"ejects":0,"spawns":1,"decryptedOk":50}
```

What this establishes:

- The handshake, the `DKS ^ EKS` key derivation, the spawn, the target packets and the world-update
  decode all work end to end (`decryptedOk` tracks every successfully decrypted frame).
- The **integrity field** in `SetTarget` is checked by the mock and matches on every packet
  (`[integrity OK]`). `verify_all.ps1` greps the log for `integrity MISMATCH` and reports the count;
  across all suites the count is zero.
- Cell ids are assigned sequentially from 1000 by the mock; three bots are driven to the same
  coordinate and each of them decrypts all three bots' traffic (the mock decrypts with the right key
  per connection — `integrity OK` for each bot's key against each target packet).

This validates the *protocol layer*. It says nothing about the live server, which is the point of
§6.4.

### 6.3 Packet captures — `fpcaps/`, `fpcaps2/` (a negative result)

Two capture directories, **not included in this repository** (§9). They contain one file per TLS
channel handshake, each 517 bytes, named by the SNI host it was captured on.

The observation that matters is the aggregate one: the hosts in the captures belong to the
Google/Firebase/analytics, Facebook-graph, emulator-advertising and game-analytics families. **No
capture corresponds to a game socket.** `fpcaps2/` adds more of the same categories and still no
game socket.

Two readings, and the second is the more likely:

1. The game socket is not TLS to a named host, so a name-keyed capture would not surface it.
2. The game socket was not being captured at all — the capture configuration filters by known
   channels, and the game's channel was never added.

Either way, the captures fail at exactly the point the research needs. This is the most useful
negative result in the set, because it says the next capture has to be configured differently, not
that the traffic was absent.

### 6.4 Reachability probe against a live host — `scripts/probe.js`

`scripts/probe.js` (in this repository) is a deliberately read-only probe: it resolves DNS, opens
TCP, completes a TLS handshake and attempts a WebSocket upgrade, but **opens no game session and
sends no spawn**.

The measured outcome, layer by layer (from the probe and the farm project's own live-server status
notes):

| Layer | Result |
|---|---|
| System resolver | `ECONNREFUSED` for every name under the game's domain — a local resolver block, not NXDOMAIN. |
| Public resolvers | Resolves, to three addresses in AWS `ap-south-1` (Mumbai). |
| TCP 443 | Open on all three, 45–83 ms. |
| TLS | **Succeeds.** Valid certificate for `*.agario.miniclippt.com`, TLSv1.2. |
| Control: a public WebSocket echo endpoint | **Accepted** — so WebSockets work from this network. |
| Miniclip WebSocket upgrade | **Rejected** — close code `1006`, "socket hang up". |

Rejected at every path tried (`/`, `/?party_id=`, `/?party=`, and a path carrying a specific party
code), over both the hostname and the direct IP with correct SNI and `Host`, with three different
`Origin` values and with none.

The conclusion that follows: **the probed live host is reachable and speaks TLS, but it is not
the game WebSocket endpoint.** It is most likely an HTTP API or CDN front end; the actual game
socket is negotiated at runtime by the mobile client and is not published. The domain is a CDNs
front door, and the CDN is the layer that fingerprints the client (§7.2).

The control-socket probe is the important control: a working public WebSocket in the same session
rules out "WebSockets are blocked here".

### 6.5 Emulator graphics artefact — `_hog.log`

An unrelated stress test that happens to sit in the same working directory:

```
allocating 2.60 GB VRAM...
allocated. free now: 4.302734375 GB
releasing
```

It is recorded here only so that the file is not mistaken for part of the protocol work: it was a
GPU-memory allocation check on the emulator, and it is unrelated to the networking investigation.

---

## 7. Current progress and known limitations

### 7.1 What works

| Area | Status |
|---|---|
| Mod control protocol | **Mapped.** Framing, both ports, the envelope, both packet-id tables, the key lifecycle, the reversed-host quirk. |
| Native hooking layer | **Identified.** DobbyHook runtime, four JNI exports, the hooked touch selector. Not fully reversed. |
| Game protocol (farm) | **Implemented and verified against a mock.** Handshake, XOR cipher, int32 `SetTarget`, LZ4 world updates, integrity checks. It targets the **desktop** protocol, not the mobile one (§5.5). |
| Farm control plane | **Working.** WebSocket control server, web UI, fleet lifecycle, staggered connects, per-bot reconnect with jitter. |
| Mobile game protocol (MCCourier) | **Mapped** (§5.1, §5.2). Framing, envelope, the 182-type schema, the message table, the login sequence. |
| Mobile credential algorithm | **Solved and confirmed** (§5.3). AES-128-CBC under a static key, the base64/CRLF convention, the plaintext shapes. Verified against captured ciphertexts; the key itself is not published. |
| Live transport — web path | **Blocked** — see §7.2. |
| Live transport — mobile path | **Not blocked by fingerprinting** (§5.1): plain TCP, no TLS. Blocked on a completed fresh login instead (§5.6). |

### 7.2 What is blocked

**The web path.** The farm has **never completed a live connection**. The chain of evidence:

1. The probed hostname resolves and completes TLS, but refuses the WebSocket upgrade with
   close code `1006` (§6.4) — a valid handshake and certificate, so it is not a TLS problem.
2. The classic desktop Agar.io bot architecture does **not** use the CDN hostname; it connects
   straight to a raw `IP:port`, because the hostname is the layer doing the TLS-stack fingerprinting
   (JA3/JA4) and hanging up on non-browser clients.
3. JA3 hashes the TLS *ClientHello* — it identifies the TLS stack, not the HTTP headers — so
   spoofing a `User-Agent` does not change the fingerprint. Node's `ws` produces a JA3 distinct from
   Chrome's, Android's OkHttp, and Miniclip's native client.

So the blocker is a transport-fingerprinting problem, not an engineering problem. The protocol work
is done and is not the bottleneck.

Two supporting facts worth carrying forward: the APK shows **no Play Integrity gate on the game
socket** and **no certificate pinning** was observable on that path, and the socket accepted a stock
TLS stack during testing. Neither is proof of absence, but both argue against a server-verified
attestation requirement.

**The mobile path is a different blocker.** The second wave (§5) established that the mobile client
does not use TLS or WebSocket at all — it speaks MCCourier over plain TCP on ports 9000 and 9001
(§5.1). So none of the fingerprinting reasoning above applies to it. What blocks the mobile path
today is narrower and more ordinary: **no fresh live login has completed** (§5.6). The credential
algorithm is confirmed offline against captured ciphertexts, but the logins attempted against the
live matchmaker were refused, because the captured persist identities are expired and the shape has
to be the one the server asked for. The protocol work is likewise not the bottleneck there.

### 7.3 Limitations of the findings themselves

- **The packet map is derived from one build.** The table in §4.5 is from `SharkMod_1.8.8.apk`
  (D8 8.13.19). A different build may renumber ids. The *structure* — envelope, ports, framing —
  is more durable than the numbers.
- **The 1004 row is a default arm, not a designed packet.** `handlePacket`'s default branch catches
  any id outside 1001–1005 and reports *"Unkown Packet Received"*. Because 1004 is simply the first
  key that is not covered by a handler, treat "1004 → error" as "anything else → error", and do not
  assume the operator sends 1004 deliberately.
- **The native config schema is only partially known.** The Java side reads `region`, `mode`,
  `party`, `seperate_party`, `name`, `multi_mode`, `target_uid`, `use_length` out of
  `nativeGetBotConfig()`, but the full schema lives in `libMyLibName.so` and has not been dumped.
- **The desktop game protocol is reconstructed from published references.** The world-update flag
  semantics in particular (colour / skin / name gating) may differ on the current build.
- **`?party_id=` is a guess**, not a verified query parameter, and it is never exercised because the
  upgrade fails first.
- **The captures are inconclusive** (§6.3), so "no game socket in the captures" is a fact about the
  capture configuration as much as about the traffic. The second wave explains it: the mobile game
  socket is **plain TCP**, and the capture configuration filtered by TLS channel, so it could never
  have surfaced (§5.1).
- **The mobile credential is confirmed offline, not live.** Valid PKCS#5 padding on independent
  captured ciphertexts and byte-exact re-minting are strong evidence that the algorithm is right
  (§5.3), but a live login has not yet been completed (§5.6). "The algorithm is correct" and "the
  login is accepted" are two different claims and only the first is established.
- **The mobile protocol was decoded from one client build.** Message ids, field numbers and the
  message-27 configuration block differ between builds (§5.2), the same way the mod's packet map
  does (§4.5).
- **Feed and split remain uncharacterised** in the mobile protocol (§5.6), as they were in the
  desktop one.

### 7.4 Limitations of the tooling in this repository

- `ag11.py`, `ag12.py`, `ag14.py` raise `struct.error` on the current androguard (§3.6). This is
  deliberate: their logic is preserved as the historical record of the failed approach. Their
  *androguard compatibility* fix (`.get_code()` → `.get_code().get_raw()`) was applied so they fail
  on their own logic bug rather than on an API change.
- `ag13.py` and `ag15.py` run to completion and report `packed-switch not located` /
  `no packed-switch struct found` — again, the honest output of the wrong-ident scan.
- `ag2.py` and `ag8.py` print nothing; their class-name matching is wrong by construction (§3.2).
- `scripts/ag16_packetswitch.py` is the replacement for all of the above and is the script to run.
- `scripts/_paths.py` requires the third-party inputs to be present; they are not in the repository,
  so a fresh clone must supply them before any script other than `ag16_packetswitch.py`'s helpers
  will run.
- `scripts/protocol/mccourier.py` needs **no** third-party input and no third-party package — it is
  stdlib only, and its builders and decoder work on a fresh clone. It reads the captures and the
  proxy log through the `CAPTURES_DIR` anchor when you point it at one.
- `scripts/cred/verify_refrepo_key.py` needs `pycryptodome`, the captures and the login key. The key
  is **not** in the repository and the script deliberately accepts it only through
  `AGARIO_LOGIN_KEY` or `samples/login_key.txt`; with neither set it stops and says exactly what to
  supply. That is the intended behaviour, not a bug — see §9.

---

## 8. Next steps

**Transport (the web-path blocker):**

1. **Capture the real socket URL from a browser client.** Join a party in the desktop client, capture
   the app's traffic (a laptop hotspot with mitmproxy/Charles, or a browser proxy), and read the
   `wss://` upgrade request. Take the **full URL including path and query** — the party code almost
   certainly travels in it, which is why the `?party_id=` guess in the farm is unconfirmed. This is
   the single highest-value action *for the web path*; everything else is guesswork until the URL is
   known. Note that the **mobile** client does not do a WebSocket upgrade to the game at all
   (§5.1) — this item does not apply to it.
2. **Connect by raw IP with SNI.** The farm already supports `connection.serverName`: put the raw
   game-server address in the URL and the certificate's hostname in `serverName`, so the client
   connects to the IP while presenting the right name for SNI and `Host`. This is the classic
   Agar.io bot pattern and is covered by the test suite.
3. **Only if fingerprinting still blocks**, drive a real browser (Playwright/Selenium) or use a
   modded client. Both are strictly worse than (2) if (2) works.

**Detection resistance:**

4. **Humanise the movement.** Constant-velocity bots are trivially separable even on a clean
   transport; human pointer trajectories have characteristic acceleration curves and
   reaction-time distributions. Add jitter to target interpolation.

**The mobile path (§5):**

5. **Complete a fresh live guest login.** The credential algorithm is confirmed (§5.3); what is
   missing is a login the server *accepts*. Mint a fresh guest identity, answer with the shape the
   matchmaker asked for, and expect `mt=42`. One shape per connection — burning the fallback shapes
   back to back is the refuse loop, and it costs the source address's standing.
6. **Respect the rate limit.** The bootstrap host admits roughly one handshake per minute per source
   IP, and refusals are counted per source address. Pace the fleet accordingly.
7. **Map the arena state.** The field semantics inside message 90's field 48 are still unmapped, and
   the schema is protobuf-lite, so the names cannot be recovered from the binary.
8. **Find the feed and split message ids.** Neither appears as a distinct client→server message in
   the capture corpus; it needs a capture in which the player feeds and splits.
9. **Decide which protocol the farm should speak.** The sibling farm implements the desktop
   protocol (§5.5). A mobile-protocol client is a different implementation — MCCourier over plain
   TCP — and `scripts/protocol/mccourier.py` is the base for it.

**Completing the first wave's analysis:**

10. **Dump the native config schema.** `libMyLibName.so` is only 1.2 MB; a Ghidra pass over
    `nativeGetBotConfig` would yield the complete config JSON — including the full `multi_mode` map
    and the meaning of `target_uid`.
11. **Enumerate the hooked selectors.** `onTouchesBegan:original:` is one string in 7,008. The
    DobbyHook call sites can be found by locating references to `DobbyHook` in the library and
    recovering the selector strings they pass; the earlier pass found nine hooked selectors but did
    not record them in this repository.
12. **Re-run the packet-map decoder against other builds** of the mod to test the §7.3 claim that
    the numbering is build-specific. `ag16_packetswitch.py` takes the APK path from
    `scripts/_paths.py`, so it is a one-line change per build.
13. **Replace the live-host probe with a capture-driven one.** The captures in §6.3 show the capture
    configuration was the limiting factor; fix that first, then re-probe.

---

## 9. Material deliberately excluded from this repository

This repository publishes **analysis and tooling**, not material that belongs to someone else or that
carries live credentials. The following were present on the research machine and are deliberately
absent:

| Excluded | Why |
|---|---|
| The API key extracted from the APK, and the key file it was staged in | A live credential. The document describes its *role* structurally only — an API key extracted from the APK is used to reach one endpoint. |
| `SharkMod_1.8.8.apk`, `installed_agar.apk` | Third-party APKs, 138.4 MiB each. Described by name and size only. |
| `engine_arm64.so`, `classes13.dex`, `libMyLibName.so` | Third-party binaries. Described by name and size only. |
| `fpcaps/`, `fpcaps2/` | Raw captured traffic, including Firebase/analytics and Facebook-graph traffic and device/account identifiers. |
| The operator's endpoint host and purchase URL | Not needed for the analysis and not ours to publish. |
| Resolved CDN addresses, party codes, device/account identifiers | Live infrastructure and account detail. |
| Operator-server hostnames recovered from the captures | Aggregate behaviour is reported instead. |
| **The 16-byte static login key** recovered from the client (§5.3) | Live credential material — it authenticates a login to the game's own servers. The documents describe *that a static key exists and that the captured blobs decrypt under it*, and say where it can be re-derived; they never contain the key. `scripts/cred/verify_refrepo_key.py` reads it from `AGARIO_LOGIN_KEY` or from `samples/login_key.txt` and stops with an actionable message when it is absent. |
| **299 guest tokens** and **832 proxy credentials** from the public reference implementation (§5, and `docs/reference-repo-analysis.md` §6) | Live credentials, already exposed publicly by a third party. The *fact* that they were committed is a finding and is written up; the values are not. Only the counts appear. |
| The login captures, the arena captures and the proxy transcript | Raw traffic containing guest tokens, device identifiers, session keys, JWTs and party codes. |
| The game's bootstrap and arena hostnames, their addresses, and the configuration/service endpoints found in the client | Live infrastructure. Referred to structurally ("the bootstrap host", "the arena host") throughout. |
| The reference implementation's own source | Read-only third-party code. Its *findings* are analysed and cited; its code is not vendored here. |

`.gitignore` enforces the mechanical half of this: `*.apk`, `*.so`, `*.dex`, `fpcaps/`, `captures/`,
`*.log`, `*.err`, `samples/`, `out/`, and the key/token patterns.

---

## 10. References

**In this repository**

- `scripts/ag1.py` … `scripts/ag15.py` — the investigation, in order.
- `scripts/ag16_packetswitch.py` — the verified packet-map decoder (§3.6).
- `scripts/_paths.py` — repository-relative path anchors.
- `scripts/README.md` — per-script purpose, inputs and outputs.
- `scripts/protocol/mccourier.py` — the MCCourier codec (§5.1, §5.2).
- `scripts/cred/verify_refrepo_key.py` — the ground-truth credential check (§5.3).
- [`docs/protocol-mccourier.md`](protocol-mccourier.md) — the mobile wire protocol (§5).
- [`docs/credentials.md`](credentials.md) — the credential, its shapes and its evidence (§5.3).
- [`docs/reference-repo-analysis.md`](reference-repo-analysis.md) — the reference implementation and the security note (§5).

**External references**

- [Agar.io protocol reference — AgarExposer/AgarProtocol](https://github.com/AgarExposer/AgarProtocol)
- [Public reference Agar.io-mobile bot farm — Princeagar22/p](https://github.com/Princeagar22/p) — read-only reference material; the analysis is in `docs/reference-repo-analysis.md`
- [Diep.io protocol — FlorianCassayre](https://github.com/FlorianCassayre/diep.io-protocol)
- [Play Integrity API overview](https://developer.android.com/google/play/integrity/overview)
- [Secure the environment — Android fraud prevention](https://developer.android.com/security/fraud-prevention/environment)
- [slbot — slither.io bot; notes on servers rejecting native WebSocket clients](https://github.com/guanqun-yang/slbot)
- [Agar.io help centre — party mode and anti-teaming rules](https://help.agar.io/hc/en-us/articles/115012644888)

---

*Research notes. The mod's operator, the game publisher and the original authors of any referenced
project are not affiliated with this work. Reverse engineering was performed on artefacts the
researcher already had in their possession; no access control was bypassed and no service was
attacked.*
