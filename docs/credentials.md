# Credential minting — the message 51 login ticket

**Status: solved.** The cipher, the mode, the plaintext shapes, the wire convention and the
choreography are all determined, and the key is confirmed against independent captures.
**Scope:** the encrypted handshake blob the server sends as `mt=120`, and the credential the client
sends back as `mt=51`.

> **The key is not in this repository.** It is live credential material. This document describes
> *that a static 16-byte AES key exists in the client and that the captured blobs decrypt under it*,
> and it says where the key can be re-derived (§8) — but it does not hand the key out.
> [`scripts/cred/verify_refrepo_key.py`](../scripts/cred/verify_refrepo_key.py) reads it from the
> environment or from an untracked local file, and fails with an actionable message when it is
> missing.

---

## 0. TL;DR

| question | answer |
|---|---|
| what is encrypted | two blobs: the server's `mt=120` handshake blob, and the client's `mt=51` credential |
| cipher | **AES-128 in CBC mode, PKCS#5 padding** |
| key | a **static 16-byte constant** recovered from the client — *not* per-session, *not* a PBKDF2 output |
| IV | a fresh random **16 bytes** per encryption, prepended to the ciphertext |
| wire form | `base64(IV ‖ ciphertext)` with a **literal CRLF** injected at a fixed *character* index |
| CRLF index | **48** for a guest ticket, **208** for an account ticket |
| plaintext | a small `login_request` protobuf whose **outer field number** selects the shape |
| shape selection | the server's handshake blob names the shape; the client must answer with that shape |
| is the key confirmed? | **yes** — valid PKCS#5 padding on two independent captured ciphertexts, and byte-exact re-minting |

---

## 1. The cipher and the mode

Both opaque blobs use the same primitive:

```
blob = AES-128-CBC-PKCS5Padding( key, iv, plaintext )
       \_____ 16-byte static key _____/\__ fresh 16-byte IV __/
```

with the IV **prepended** to the ciphertext before encoding.

Three details came out of the client's own code and are worth stating precisely, because each one
was wrong in an earlier revision of this analysis:

**The algorithm string is `"AES"`, not `"AES-128"`.** The client hands the key straight to
`SecretKeySpec`, and the *key length* picks the variant — 16 bytes gives AES-128, 24 gives AES-192,
32 gives AES-256. A key of the wrong length does not fail loudly; it changes the cipher.

**The argument order is `(DATA, KEY, IV)`.** The client's helper is declared

```
encryptAES128(byte[] data, byte[] key, byte[] iv)
    -> encrypt(data, key, 1, "AES/CBC/PKCS5Padding", iv)
```

An earlier revision of this analysis read the same call site as `(KEY, IV, DATA)`. The bytecode is
unambiguous: the `SecretKeySpec` is built from parameter 1, the `IvParameterSpec` from parameter 4,
and `doFinal` is called on parameter 0.

**The key is a static constant, not a derived one.** The engine reads it from the application's
environment configuration, under the property name `protoEncryptionSecret`, and passes it to
`SecretKeySpec` with **no key-derivation function in between**. It is the same 16 bytes on every
session, on every device, for the lifetime of the build.

### 1.1 Where the key comes from

`protoEncryptionSecret` is a value in the client's *environment configuration* — a small
configuration document that ships with the app and is refreshed from the publisher's configuration
service at startup. On device it is stored in an encrypted form; in the engine it is a plain
property on the application object.

Two consequences follow, and they are the reason the key is *findable* even though it is not a
literal string in the binary:

- It is **not** a literal in the engine's `.rodata`, which is why a sweep of every 16-byte window of
  the engine (8 834 120 windows) found nothing (§6.4).
- It *is* recoverable from the client, and it *is* present in a public third-party implementation of
  this protocol, which is how it was obtained here. See
  [`reference-repo-analysis.md` §2](reference-repo-analysis.md#2-the-credential-algorithm-it-uses)
  and §8 below.

---

## 2. The plaintext shapes

### 2.1 The shape table

The login plaintext is a `login_request` protobuf. Its **outer field number** selects the layout —
and the number the matchmaker wants is told to the client by the handshake blob:

```
shape id  ->  family
   3      ->   v6
   2      ->   v6
   5      ->   v6
   4      ->   v4
   1      ->   v1
```

The matchmaker picks the id **per connection** and puts it in the decrypted handshake blob. A client
that answers with the wrong shape is refused — silently, which is the hardest failure mode to debug
(§4.3).

The layouts, as observed in captured logins and as implemented by the reference client:

| outer field | layout |
|---|---|
| 1 | `f1 { f1: 2, f2: <version block>, f3: { f2: <persist> } }` |
| 2 | `f2 { f1: { f2: <persist> }, f2: 2, f5: <version block> }` |
| 3 | `f3 { f3: 2, f4: <version block>, f5: { f2: <persist> } }` |
| 3 | `f3 { f3: 2, f4: <version6 block>, f5: {} }` — the empty "v6" guest ticket |
| 4 | `f4 { f3: <version block>, f4: <persist>, f5: 2 }` |
| 5 | `f5 { f1: 2, f2: { f2: <persist> }, f3: <version block> }` |

Outer fields 1, 2, 3, 4 and 5 all appear in captured logins that the server answered with `mt=42`.
Outer field 3 additionally carries the **empty** guest form: a fresh guest that has never persisted
an identity is answered with a ticket that carries the version block but **no persist token at
all**.

### 2.2 The version block

Both version blocks are a four-field message of the same shape, with different numbers:

```
version block    = vint(1, 942)  + ld(2, "26.6.0") + vint(3, 3) + vint(4, 530)
version6 block   = vint(1, 1054) + ld(2, "26.6.0") + vint(3, 3) + vint(4, 474)
```

`vint` is a varint and `ld` is a length-delimited string. The version string is the app's
`versionName`; the two leading numbers are the client build's internal protocol numbers, and the
`v6` family uses the newer pair.

### 2.3 The persist token

The **persist token** is the client's durable identity: a fixed-width ASCII string that the client
generates once and reuses across sessions, so that a returning device is recognised as the same
player. A fresh guest identity is a fixed four-character tag followed by 140 random characters.

Two shapes of ticket exist, and only two, across the whole capture corpus:

| login type | raw bytes `X` | ticket length on the wire |
|---|---|---|
| guest | 48 B | 66 B |
| account | 208 B | 282 B |

> **A mis-parse worth remembering.** An early revision of the protocol notes recorded the guest
> credential as **67** bytes with a 49-character first half. That leading `B` is **field 85's length
> byte**, not part of the credential. The real first half is **48 characters** and the real
> credential is **66 bytes**. Any tool that believed the 67-byte figure was pairing the wrong halves.

---

## 3. The base64 + CRLF convention

The credential is not a single base64 string, and the CRLF in the middle is not a line break in a
transcript. It is part of the credential, and its position is fixed.

```
credential = base64(A)  +  "\r\n"  +  base64(B)
             where      A = X[: 3|X| // 4 ]
                       B = X[ 3|X| // 4 : ]
                       X = IV(16) || AES-CBC-ciphertext
```

Two of the halves are base64-encoded **separately**, so each carries its own padding, and they are
joined by a literal CRLF.

**Equivalently — and this is the form the client actually builds it in:**

```
credential = base64(X) with a literal CRLF inserted at character index |X|
```

The two descriptions are the same bytes, and they are the same bytes because of an arithmetic
detail: `|X|` is always a multiple of 4, so `|A| = 3|X|/4` is always a multiple of 3, so
`base64(A)` is exactly `|X|` characters and is exactly the first `|X|` characters of `base64(X)`.

| ticket | `\|X\|` | `\|A\|` | `\|B\|` | base64(A) | base64(B) | CRLF at character index |
|---|---|---|---|---|---|---|
| guest | 48 | 36 | 12 | 48 | 16 | **48** |
| account | 208 | 156 | 52 | 208 | 72 | **208** |

Total lengths: guest `48 + 2 + 16 = 66`, account `208 + 2 + 72 = 282` — matching §2.3.

The split at three quarters is not an arbitrary constant: it is what the corpus measured before
anything was known about the cipher, and it is what the client's own layout produces. Two
independent derivations, one number.

---

## 4. Mint-then-connect: the choreography

The client does **not** have a credential before it connects. It gets one. The order is:

```
 1.  connect to the bootstrap host (TCP, plain)
 2.  C->S  70   ping                       {f58{f2:0}}
 3.  C->S 119   handshake request          {f111{}}
 4.  S->C 120   handshake blob             {f112{f1:<base64>}}
       |
       |  decode base64 -> IV(16) || ciphertext
       |  AES-CBC-decrypt with the static key
       |  -> a nine-byte protobuf:
       |       field 1 = the shape id the server wants (4 -> v4, 1 -> v1)
       |       field 2 = a millisecond timestamp
       |
 5.  MINT the credential for that shape:
       plaintext = encode_login_plaintext(persist, shape)
       iv        = os.urandom(16)
       ciphertext= AES-CBC-PKCS5(key, iv, plaintext)
       credential= base64(iv || ciphertext), CRLF inserted at character |X|
 6.  C->S  51   login request              {f85{f1:<credential>}}
 7.  S->C  42   login response  -> success
```

The credential is **tied to the blob it was minted against**. One capture shows the client opening
**two** connections, abandoning the first blob, and sending its `mt=51` on the second. A credential
minted for a stale blob is not merely rejected later — it is rejected in a way that is easy to
misread.

### 4.1 The failure signature

The server does not explain itself. A credential it cannot verify gets **no reply at all** — no
`mt=42`, no `mt=120`, nothing — and the connection simply stays open. A random credential of the
right shape and a genuinely stale credential produce **byte-identical** silence. That is the
signature of a wrong shape, a wrong key or an expired persist, and it is indistinguishable between
them from the outside.

### 4.2 The refusal loop

The reference implementation's own rule, learned the same way: a single run must **not** burn the
fallback shapes back to back. Trying shape 5, then shape 3, then shape 1 on three consecutive
connections against one source address reproduces the refuse loop that the live app also hits —
handshake fine, profile closed — and it burns the account's standing. One shape per connection.

### 4.3 Rate limiting

The bootstrap host rate-limits to roughly **one handshake per minute per source IP**; back-to-back
connections time out. That is an operational limit, not a protocol error, and it is easy to
misdiagnose as a broken implementation.

---

## 5. Why the key is confirmed

Three independent lines of evidence, in increasing order of strength.

**1. The cipher is right.** The client's own crypto helper is `AES/CBC/PKCS5Padding` with the
algorithm string `"AES"`, and the key goes to `SecretKeySpec` with no KDF in between (§1). A wrong
cipher cannot produce a plaintext that parses.

**2. The plaintext is a valid protobuf with the expected shape.** Decrypting a captured handshake
blob yields a nine-byte message whose field 1 is the shape id — `4` in one capture, `1` in another —
matching what the matchmaker asked for.

**3. The padding is valid on two independent captures.** This is the decisive one, and it is
decisive *because of where padding lives*.

> **The methodological trap.** Every earlier key sweep in this investigation used a detector that
> looked at the **first** plaintext block — "does the plaintext contain the session blob?". In CBC
> mode the first block is `E(key, pt[0:16] ⊕ IV)`, so that detector fails for **every IV the sweep
> did not guess**. It is a systematic false negative, not bad luck: the sweep was measuring the
> wrong thing.
>
> The correct detector is **PKCS#5 padding validity**, which lives in the *last* block and is
> therefore completely **IV-independent**. One AES decryption per candidate key tests that key
> against every possible IV at once.

Two independent captured ciphertexts both decrypting to valid PKCS#5 padding under the same key is
a **~1-in-65,536** coincidence — and because the padding detector is IV-independent, a hit is a hit
on the *key*, not on a lucky guess of the IV.

Add to that: every captured credential **re-mints byte for byte identically** — same key, same
plaintext, same CRLF position — and the `mt=51` frames built from them are byte-identical to the
captures in both envelope forms (plain and zlib). A byte-exact re-mint is not a coincidence at all.

The reproducible part of this lives in
[`scripts/cred/verify_refrepo_key.py`](../scripts/cred/verify_refrepo_key.py), which decrypts the
captured `mt=120` blobs and reports the padding validity and the shape id for each. Supply the key
through `AGARIO_LOGIN_KEY` or `samples/login_key.txt` and it runs; without it, it stops and tells you
so.

---

## 6. What was ruled out

Everything below was tested against **correctly paired** ground truth — the handshake blob and the
credential from the same session, never a blob from one capture against a credential from another.
(The one tool that made that mistake was invalidated by it, and its negative result proved
nothing.)

### 6.1 PBKDF2 — the dead end

The client **does** contain `deriveKey` and `PBKDF2WithHmacSHA1`. They are real, and they are on
the wrong path.

- Every `deriveKey` call site uses **`keyLength = 20`** with a small iteration count, and belongs
  to the **HMAC-SHA1** path — a 20-byte output is HMAC-SHA1's natural length, not AES's.
- The credential path never calls it. The key comes from a configuration property and goes straight
  to `SecretKeySpec`.
- The `cryptoPassword` / `setCryptoPassword:` strings in the binary belong to a **different
  subsystem**, not to login.

This is why every PBKDF2 sweep in this investigation failed: it was testing a hypothesis that the
bytecode had already refuted. See also the argument-order correction in §1.

### 6.2 The IV-dependent detector

Described in §5. It is listed separately because it invalidates *results*, not just attempts: a
sweep with a first-block detector cannot produce a false positive, but it also cannot produce a
true positive unless it guesses the IV as well as the key.

### 6.3 The credential is not self-describing

No prefix of the credential is a PBKDF2, HMAC or SHA output over the session blob or the client
token — 3 135 750 combinations tested, no hit. So there is no hash in the ticket that an online
cracker could be pointed at. This is why an online cracker was never applicable: AES is one-way, and
the only artefact on the wire is a ciphertext.

### 6.4 The sweeps

All of these ran with the strict, IV-independent detector (valid PKCS#5 padding, or a protobuf that
consumes the buffer exactly):

| hypothesis | outcome |
|---|---|
| AES-128/256 in ECB, CBC, CTR, CFB, OFB over `X`, `A` or `B`, with keys derived from the blob, the client token, their hashes and combinations, and IVs spanning zero, key halves and blob halves | no hit |
| HMAC-SHA1/256/384/512 and SHA-1/256/384/512 over `{A, B, X, the base64 texts, the whole credential, the blob, the client token}` against `B` whole and truncated | no hit |
| `B = HMAC(K, A)[:|A|/3]` — the most attractive reading of the layout, because `\|B\| = \|A\|/3` holds exactly in both ticket types | no hit |
| known-plaintext attacks assuming the plaintext echoes the session key at offset 0…16 (ECB block relation, CBC block relations, CTR counter relation), AES-128 and AES-256 | no hit |
| every one of the **8 834 120** 16-byte windows of the engine's `.rodata` / `.data` / `.data.rel.ro` used as an AES key against `X` (ECB; CBC with a zero IV; CBC with `IV = X[:16]`) | 0 hits in 606 s |
| the same sweep over the 32-byte windows (AES-256) | 2 hits, both coincidences — the joint multi-session check failed on both |
| every literal / MD5 / SHA-1 / SHA-256 of the engine's 62 573 strings as a 16-byte AES key | 0 joint hits |
| all **348 437** strings of the engine's `.rodata` **and** every one of the APK's 13 dex files, tried (a) as a PBKDF2 password (2 iteration counts × 6 salts × 3 key lengths) and (b) directly as a 16-byte AES key with 5 IVs | no hit |
| `protoEncryptionSecret` present in any dex, asset or resource | no — it appears only in the engine, once |
| ECB-style key reuse: no 16-byte block shared between any two of the 99 account credentials at the same offset, and 99 distinct values at every block position | the key/keystream is **per session** |
| the client-side secrets in the corpus used as the key or as an HMAC key: the 24-char base64 token from message 21 (16 raw bytes, fresh per session), the message-40 device identifier, the message-74 push token, the message-104 nonce, the message-35 quest string | no hit |

### 6.5 The client-side secrets that *are* visible

For completeness, the capture corpus exposes the following client-side values, all of which were
tested as key material and all of which failed. Their values are not reproduced here.

| message | field | payload |
|---|---|---|
| 21 | f51.f1 | a 24-char base64 token → 16 raw bytes, fresh per session |
| 40 | f59.f1 | a device identifier of the form `<serverId>.<epoch>` |
| 74 | f52.f1 | a push-notification token (≈142 chars), zlib-compressed |
| 104 | f104.f1 | the 32-bit nonce |
| 35 | f77.f1 | a fixed quest-activation string |

The message-74 push token is the only one of these that is a genuine per-user secret rather than a
session artefact, and it does not work as a key either.

---

## 7. The steering correction

This document is also where the **steering field-order bug** is recorded, because it was found in the
same place and fixed in the same pass.

```
mt=50  { f53 { f2: Y, f3: X } }
```

**Field 2 is the VERTICAL component. Field 3 is the HORIZONTAL component.**

The first version of the codec had them swapped — `f2` was being written with the horizontal value
and `f3` with the vertical one. The symptom is subtle: the frames still parse, still carry two
plausible unit floats, and still look like steering. A bot built on the swapped codec moves
correctly on the axes but at 90° to where it is aiming — it steers to the right when it means up.

The public reference implementation settles it: it emits `mt=50 {f53{f2: Y, f3: X}}`. The fix in
`mccourier.build_steer(dx, dy)` is to keep the public signature and swap what goes into each field:

```python
inner.append((2, dy))   # field 2 = vertical
inner.append((3, dx))   # field 3 = horizontal
```

The protocol write-up repeats the rule in
[`protocol-mccourier.md` §4.4](protocol-mccourier.md#44-steering).

---

## 8. Re-deriving the key

The key is a **static 16-byte constant** in the client's environment configuration, under the
property name `protoEncryptionSecret`. It is not a literal string in the engine's `.rodata` (§6.4),
which is why binary string sweeps never found it.

There are two routes, and both are legitimate for someone who already has the client:

1. **From the client build.** The environment configuration ships with the app (in an encrypted
   asset) and is refreshed from the publisher's configuration service at startup. Decrypting that
   asset yields the property value directly. The alternative is to read it out of a live client
   through the crypto helper — the client hands the key straight to `SecretKeySpec`, so an
   interceptor on that call site sees it.
2. **From a public reference implementation.** The key, the minting code and the handshake decrypt
   are all present in a public third-party implementation of this protocol. See
   [`reference-repo-analysis.md` §2](reference-repo-analysis.md#2-the-credential-algorithm-it-uses).

This repository deliberately publishes neither the key nor a way to fetch it. What it publishes is
the *method*: how to use a key you already have, and how to check that a candidate key is the right
one.

To run the check locally:

```powershell
# Option A -- environment variable (never printed, never committed)
$env:AGARIO_LOGIN_KEY = '<the 16 ASCII bytes>'
python scripts\cred\verify_refrepo_key.py

# Option B -- a local file inside the git-ignored samples/ directory
#           samples\login_key.txt, containing the 16 ASCII bytes
python scripts\cred\verify_refrepo_key.py
```

The script also needs the captures, which are **not** committed. Put them in `captures/`, or point
`AGARIO_CAPTURES_DIR` at the directory that holds them:

```powershell
$env:AGARIO_CAPTURES_DIR = 'C:\path\to\your\captures'
```

---

## 9. Files

| file | purpose |
|---|---|
| [`scripts/cred/verify_refrepo_key.py`](../scripts/cred/verify_refrepo_key.py) | decrypts the captured `mt=120` blobs with the supplied key and reports padding validity and the shape id |
| [`scripts/protocol/mccourier.py`](../scripts/protocol/mccourier.py) | the frame codec — envelope, request, steering and ping builders |
| [`scripts/_paths.py`](../scripts/_paths.py) | the path anchors: `CAPTURES_DIR`, `LOGIN_KEY_FILE`, `REPO_ROOT` |
| [`docs/protocol-mccourier.md`](protocol-mccourier.md) | the wire protocol this credential sits in |
| [`docs/reference-repo-analysis.md`](reference-repo-analysis.md) | the third-party implementation the algorithm was recovered from |

The credential *minting* code — the plaintext encoders for every shape — is deliberately not
published here. It is a login-credential generator, and publishing it adds nothing that the
protocol description above does not already imply, while making the repository considerably more
useful to somebody else.

---

*Research notes. The game publisher, the authors of any referenced project and the operator of any
referenced service are not affiliated with this work. Reverse engineering was performed on artefacts
the researcher already had in their possession; no access control was bypassed and no service was
attacked.*
