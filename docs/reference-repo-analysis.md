# Analysis: `Princeagar22/p` — a public reference Agar.io-mobile bot farm

- **Subject:** `https://github.com/Princeagar22/p` — a third-party, publicly readable implementation
  of an Agar.io-mobile bot farm.
- **Read:** 2026-11-29, from a read-only clone. Nothing in that repository was modified, and none
  of its material is redistributed here.
- **Why it matters:** it targets **the same protocol** as this project's mobile work — Miniclip's
  mobile agar.io, MCCourier over plain TCP — and it contains the one piece that was missing: a
  working credential derivation.

> **What this document is.** A write-up of a third-party repository's findings, and an assessment of
> what is worth taking from it. It is *not* a copy of that repository's code, and it contains none
> of that repository's secrets. Where a value from that repository would be sensitive — the guest
> tokens, the proxy list, the operator's endpoint, and the static login key — it is described
> structurally and counted, never reproduced. See §6 for the security note, which is the reason the
> key handling in this repository works the way it does.

---

## 0. Summary

| | |
|---|---|
| what it is | a complete, working cloud farming bot fleet for Agar.io Mobile (Burst Arena + Classic FFA), Docker/Railway-ready |
| why it is interesting | it is a **complete working implementation of the same protocol**, including the credential algorithm that this project had been circling for weeks |
| what it settles | the credential mint (§2) — which closes the last open question in [`credentials.md`](credentials.md) |
| what it also corrects | the **steering field order** (§3.4) — a real bug in this project's codec |
| what it contributes beyond code | an operational failure-mode taxonomy that matches, independently, what this project hit on the wire (§5) |
| what must not be taken | the committed guest tokens and proxy credentials (§6) — they are live and public |

---

## 1. What that repository is

A **complete, working bot farm for Agar.io Mobile**, Burst Arena and Classic FFA, structured for
deployment to Railway or any Docker/VPS environment. Its own README describes it as *"automated
high-performance cloud farming bot fleet"*.

| File | Size | Role |
|---|---|---|
| `agar_bot_custom.py` | 426 KB / 8,754 lines | protocol engine + bot brain — self-described as "reverse-engineered from live captures of the real app" |
| `main.py` | 13 KB | fleet orchestrator / Railway entrypoint |
| `modes/follow.py` | 42 KB | follow behaviour — bots chase a target |
| `modes/avoid.py` | 23 KB | 360° predictive threat evasion (enemy velocity modelling, kill-radius veto rays) |
| `modes/feed.py` | 5 KB | eject/feed mechanics — a continuous rapid feed stream aimed at the operator's centre |
| `modes/split.py`, `modes/leave.py` | 7 / 6 KB | split; dump mass and leave |
| `token.txt` | 46 KB | **299 ready-made guest tokens** |
| `proxies.txt` | 39 KB | **832 proxy credentials** |
| `config.txt`, `game_types.json`, `login_pace.json` | small | fleet config, playlist ids, per-proxy login pacing with refusal counters |

The shipped configuration is `region = all`, `gamemode = burst`, `bot-mode = solo`, with **one bot per
proxy**.

The behavioural layer is worth naming because it shows how much of the "bot" is actually policy
rather than protocol: burst-mode token vacuuming with a small-cell threshold of `K_SMALL = 7` at 25×
priority, safe-virus farming (mass ≥ 125 and no predator within 1 200 units → +100 mass), a
danger-zone virus-avoidance rule, and proxy rotation.

The 8,754-line engine is not a library. It mixes the protocol engine, the bot brain, party and
social features, Facebook login and a local capture server in one file. This project's interest is
in roughly 15 % of it.

---

## 2. The credential algorithm it uses

This is the part that was missing, and it is stated plainly in that repository's source: a **static
16-byte AES key** for the login blob, AES-CBC with a random 16-byte IV, and the credential base64
encoded with a **literal CRLF injected at a fixed character index** — 48 for guests, 208 for
accounts.

The shape of its implementation:

```python
# decrypt the server's mt=120 handshake blob
raw = b64d_raw(handshake_b64)
pt  = AES.new(KEY, AES.MODE_CBC, raw[:16]).decrypt(raw[16:])   # PKCS5 unpad
# the plaintext's field 1 selects the login shape
return one(fields(pt), 1)

# mint the credential exactly as the app does
pt   = encode_login_plaintext(persist, shape=shape)
iv   = os.urandom(16)
ct   = AES.new(KEY, AES.MODE_CBC, iv).encrypt(pad(pt, 16))
cred = b64_crlf(iv + ct, at=crlf_at)      # base64 with a literal CRLF inside it
```

Three details make the CRLF index fall out on its own:

- the **IV is prepended** to the ciphertext and the whole buffer is encoded as one base64 string;
- the CRLF is inserted at character index **`|IV ‖ ciphertext|`** — 48 bytes for a guest ticket,
  208 for an account ticket;
- that index is *also* exactly three quarters of the buffer, which is the split this project's own
  corpus measurement had already found. Two independent derivations, one number.

> **The key is not reproduced here.** It is live credential material and it is handled the way
> [`credentials.md` §8](credentials.md#8-re-deriving-the-key) describes: read from the environment
> or from an untracked local file, never committed, never printed. What this repository publishes is
> the *method* — and the evidence that the method is right.

### 2.1 The shape table

Its login encoder keeps a table from the handshake's shape id to a plaintext family:

```python
_LOGIN_FMT_BY_F1 = {3: 'v6', 2: 'v6', 5: 'v6', 4: 'v4', 1: 'v1'}
```

and a set of encoder families — `f1/f2/f5` (the current app), `acct1..acct5`, `v1/v4/v5/v6` and
`fb1..fb5` (Facebook login). The version blocks are the app's own:

```
acct family : vint(1, 942)  + ld(2, "26.6.0") + vint(3, 3) + vint(4, 530)
v6   family : vint(1, 1054) + ld(2, "26.6.0") + vint(3, 3) + vint(4, 474)
```

A fresh guest persist is a fixed four-character tag followed by 140 random characters.

The full derivation, with the plaintext shapes and the evidence, is in
[`credentials.md`](credentials.md).

---

## 3. The protocol it speaks

### 3.1 The handshake chain

That repository documents its own matchmaker sequence in a module docstring:

```
  C->S  70   {f58{f2:0}}                      -> S->C 104  {f104{...}}
  C->S 119   {f111{}}                         -> S->C 120  {f112{f1:<blob>}}
  C->S  51   {f85{f1:<credential>}, f109:51}  -> S->C  42  (login_response)
  C->S  23   (ack)
  C->S  27   {f99{f1:<party code>}}           -> S->C  98  (party lobby)
  C->S 110   {f96{f1:13, f2:""}}              -> S->C  33  (arena redirect)
```

Reading it against this project's own corpus: the chain is the same one, with two differences worth
recording. Message **27** carries the **party code** in field 99 there, where this project's
captures show a configuration tag in the same field — the field is a general client-configuration
block whose contents differ by build. And message **110** (the feature-flag frame) goes out on the
bootstrap socket *before* the arena redirect arrives on that same socket.

### 3.2 The arena redirect and its bearer

Message 33 carries field 39 with **three** sub-fields:

```
mt=33  { f39 { f1: <bearer>, f2: <host>, f3: <port> } }
```

**Only `f1` works as the bearer.** Putting the 157-character persist token in that slot is refused
with `mt=97 {f108{f1:2}}` — `disconnect` — and the connection is closed. This project's corpus had
seen field 39 as a bare host string and never resolved it; that repository resolves it, and the
"only f1" rule is the sort of detail that only survives contact with a live server.

### 3.3 The arena socket

Message **40** follows on the arena socket, carrying the node/bearer identity in field 59 as
`<serverId>.<epoch>`. The redirect's `f1` bearer and this frame are the two halves of "prove you
are allowed in this arena".

### 3.4 The steering correction

That repository emits its steering frames as:

```
mt=50  { f53 { f2: Y, f3: X } }
```

**Field 2 is the vertical component; field 3 is the horizontal component.** This project's codec had
them **swapped** — a real bug, described in full in
[`credentials.md` §7](credentials.md#7-the-steering-correction) and
[`protocol-mccourier.md` §4.4](protocol-mccourier.md#44-steering), and fixed in
`mccourier.build_steer`.

Its tick rate is a fixed 20 Hz (0.05 s), which sits comfortably inside the 45–90 Hz band this
project's corpus measured for the real client.

### 3.5 The `mt=120` plaintext shapes

The handshake blob decrypts to a short protobuf whose field 1 is the shape id. Two shapes were
confirmed against this project's own captures:

| capture | field 1 | shape | family |
|---|---|---|---|
| a new-guest login | 4 | **v4** | `f4 { f3: <version block>, f4: <persist>, f5: 2 }` |
| a later fresh login | 1 | **v1** | `f1 { f1: 2, f2: <version block>, f3: { f2: <persist> } }` |

The decisive property is that the **same** static key decrypts both, with valid PKCS#5 padding in
both cases — a ~1-in-65,536 coincidence across two independent captures. That is what confirmed the
key; see [`credentials.md` §5](credentials.md#5-why-the-key-is-confirmed).

---

## 4. The PBKDF2 red herring

This project's own investigation had spent a long time looking for the key behind a **PBKDF2**
derivation, and it is worth recording why that was a dead end — because the dead end is the same in
both investigations.

The client **does** contain `deriveKey` and `PBKDF2WithHmacSHA1`. They are real, and they are on
the wrong path:

- every `deriveKey` call site uses **`keyLength = 20`** — HMAC-SHA1's natural output length, and
  not AES's;
- they belong to the **HMAC-SHA1** path, not the AES one;
- the credential path never calls them. The AES key is a **static 16-byte constant** taken from the
  client's environment configuration and handed straight to `SecretKeySpec`.

So the actual situation was the reverse of what the hunt assumed: there was never a derivation to
find. The `mt=120` blob is **decryptable** with a static key, and that is exactly what that
repository's code does — which is how the two lines of work met.

The full account of the sweeps that were invalidated by this is in
[`credentials.md` §6](credentials.md#6-what-was-ruled-out), including the methodological trap that
made every earlier key sweep produce a systematic false negative.

---

## 5. Operational findings

That repository's comments record failure modes that this project independently hit on the wire.
They are worth more than the code, because they are the difference between "my bot is broken" and
"the server is rate-limiting me".

### 5.1 The SYN block

> *":9000 times out, while :443 still answers."*

The bootstrap port stops answering at the TCP level while the HTTPS port on the same host keeps
working. This matches what this project saw when its own live replay started timing out: the
symptom looks like a broken implementation or a dead endpoint, and the giveaway is that the *other*
port on the same host is fine.

### 5.2 The stale-token signature

> *"TCP connects and the handshake completes, then the server closes right after the login frame.
> A stale token produces this identical shape."*

The handshake completing and the server closing *immediately after* message 51 is the stale-token
signature — and it is a **different** shape from the SYN block, so the two are distinguishable in
logs. That distinction is the whole point: the SYN block never gets a handshake at all.

### 5.3 Per-proxy refusal accounting

`login_pace.json` records, **per proxy**, the last login time and a `refusals` counter. The server
counts refusals **per source address**. A fleet that keeps one proxy and retries hard against it is
burning that proxy's standing; the accounting is per proxy, so rotating is not optional.

### 5.4 The refusal loop

> *"a single run must NOT burn the fallback shapes back-to-back — that is exactly the refuse loop
> the live app also hits (handshake ok, profile closed)."*

Trying several login shapes in sequence against one connection looks like sensible fallback
engineering and is in fact a way of getting the whole account refused. One shape per connection.
See [`credentials.md` §4.2](credentials.md#42-the-refusal-loop).

---

## 6. Security note — credentials committed to a public repository

**That repository has committed live credentials to a public Git repository.** Two files:

| file | contents |
|---|---|
| `token.txt` | **299 guest tokens**, every one of them sharing the same fixed prefix |
| `proxies.txt` | **832 proxy credentials** |

Anyone can clone the repository and use both against live servers. The consequences are not
hypothetical:

- the **proxy pool is burned** — 832 proxies used by someone else stop being usable by the owner,
  and the owners of those proxies will see the traffic;
- the **tokens are burned** for the same reason, and every token that gets used from a different
  address than the one that created it looks like a shared or stolen account to the server;
- **anti-fraud attribution points at the owner's proxies.** If a proxy is on a purchased or
  residential-IP list, the traffic that arrives through it is attributed to whoever bought it.

**The recommendation is to rotate or purge them from history.** Rotating the proxies means
replacing the pool; purging means rewriting history so the files are not reachable from the
repository at all. A `git rm` on the current tree does **not** remove them — they stay in every
commit that ever contained them, and the repository is public, so they must be assumed already
copied.

This is also the reason this repository is written the way it is. The static login key (§2) is
credential material of exactly the same kind, so:

- it is **not committed** — not in the documentation, not in the scripts, not in a sample file;
- the verification script reads it from `AGARIO_LOGIN_KEY` or from `samples/login_key.txt`, inside
  the git-ignored `samples/` directory, and **fails with an actionable message** when it is missing;
- it is deliberately not accepted as a command-line argument, because a process argument is visible
  to every other process on the machine;
- the guest tokens, the proxy credentials, the party code, the device identifiers and the operator's
  endpoint are described structurally and counted — never reproduced.

The general rule this repository follows: **publish the method, not the material.**

---

## 7. What to take, and what not to

**Take — the protocol facts, which are re-derived and cited in this repository's own documents:**

- the credential mint and the handshake decrypt (the blocker — §2);
- the shape table and the CRLF-index table (§2.1);
- the frame builders for 70 / 119 / 23 / 27 / 110 / 33 / 40 / 50 / 76 / 99 / 74 / 21;
- the "only f1 is the bearer" rule (§3.2) and the "the shape must match the server's f1" rule (§2.1);
- the steering field order (§3.4);
- the failure-mode taxonomy (§5).

**Do not take wholesale:**

- the 426 KB engine — it mixes protocol, bot brain, party and social features, Facebook login and a
  local capture server into one file. What a clean library needs is a fraction of it.
- `token.txt` and `proxies.txt` — exposed publicly (§6). Mint your own.
- the fleet's behavioural ambition. This project's target is "converge on the player and feed mass,
  with no touch capture" — not a full 360° threat-avoidance model.

---

## 8. Relationship to this project

| | that repository | this project |
|---|---|---|
| protocol | full working implementation | decoded independently — spec, codec, 182-type schema |
| credential | **solved** (static key + minting) | **solved** — and the key is confirmed against this project's own captures |
| behaviour | solo farming, follow, threat AI, party | converge on the player and feed mass; no touch capture |
| operations | proxy pool, several regions, Railway | to build |
| live status | unknown here — not run | handshake proven live; login attempted with the corrected shape |

That repository supplied the missing **key**. This project supplies the **understanding, the schema
and a clean library**. Between them they cover the path from "we can talk to the server" to "we have
a bot that plays".

---

*Research notes. The authors of the referenced repository, the game publisher and the operator of any
referenced service are not affiliated with this work. The referenced repository was read only; none
of its material is redistributed here.*
