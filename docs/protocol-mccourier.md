# MCCourier — the Miniclip mobile agar.io wire protocol

**Target:** `com.miniclip.agar.io` (Miniclip mobile agar.io), versionName 26.6.0 / versionCode 851.
**Transport:** plain TCP. There is no TLS and no WebSocket on this path.
**Status:** framing, envelope, request layout and the full message table are mapped; the credential
carried by message 51 is solved and documented separately in [`credentials.md`](credentials.md).

**Companion codec:** [`scripts/protocol/mccourier.py`](../scripts/protocol/mccourier.py) — stdlib only,
decodes and rebuilds everything described here.

> **Scope of this repository.** The protocol is described; the packets that carry live identifiers
> (guest tokens, device ids, session keys, party codes) are described *structurally* and never
> reproduced. The packet captures and proxy logs the measurements came from are not committed — see
> [`agario-bot-farm.md` §9](agario-bot-farm.md#9-material-deliberately-excluded-from-this-repository).

---

## 0. TL;DR

| question | answer |
|---|---|
| transport | plain **TCP** to the mobile bootstrap host on port **9000**, then to the arena host on **9001** |
| framing | `[uint32 BE length][body]` — the length prefix covers the body only |
| body | `agario.proto.envelope` protobuf → `f2` = content type, `f3` = plain request, `f4` = zlib request |
| request | `agario.proto.req` protobuf → **`f109` = `req_type_enum`** (the message id) plus payload fields |
| schema | protobuf-**lite** (Miniclip's `MCProtocolBuffers` fork), package `agario.proto`, 182 message types |
| steering | message **50**, field 53 = `{f2: Y f32, f3: X f32}` — **field 2 is vertical, field 3 is horizontal** |
| arena state | message **90**, field 48 |
| the two opaque blobs | the server's `mt=120` handshake blob and the client's `mt=51` credential — see [`credentials.md`](credentials.md) |
| encryption | **none at the transport layer.** `content type 1` is *zlib*, not a cipher |

> **A note on the sibling protocol.** The web/desktop Agar.io client speaks a different, XOR-obfuscated
> WebSocket protocol (documented in [`agario-bot-farm.md` §4.9](agario-bot-farm.md#49-the-game-protocol-implemented-by-the-sibling-farm)).
> The mobile client this document describes does not use it. Both are "the Agar.io game protocol" in
> casual speech, and mixing them up is the single easiest mistake to make here.

---

## 1. Transport

### 1.1 Two TCP ports

| port | role |
|---|---|
| **9000** | bootstrap — handshake, credential, login, party lobby, realm selection |
| **9001** | arena — live match traffic |

The split is visible in the captures: the bootstrap flow carries the login exchange, and the arena
flow is a long, one-directional stream of arena-state updates on a *different* socket, opened *after*
the login succeeds.

The engine's own static configuration table carries the bootstrap host name and the two port numbers
as literals, so the bootstrap endpoint is fixed per build; the arena endpoint is not (see §1.2).

### 1.2 The arena address is handed out by the server

The bootstrap reply `connect_response` (message 106) carries the arena host and its region tag in
field 100 — a host name plus a region label. The client then opens a **second** TCP connection to that
host, on port 9001.

There is also an older redirect shape in the corpus: message 33 (`reconnect`), field 39, which
carries a bare host string. The reference implementation reads the arena endpoint from message 33
instead, in a richer form — see §4.3.

Either way: **the arena address is never hard-coded by the client.** A reimplementation must read it
from the bootstrap reply.

### 1.3 No TLS and no WebSocket on this path

The captures show the MCCourier frames as plaintext TCP payload, starting immediately with the
4-byte length prefix. There is no TLS record layer, no `ClientHello`, no HTTP upgrade, and no
WebSocket framing.

The engine *does* contain a WebSocket transport (`mc::WebSocketImp`, `MCCourier::TransportChannel`,
`MCCourier::ConnectionType`), and a Node/web bot-farm using `wss://` exists. That is a **different
transport for a different client** — the web client, not the mobile one. Whether Miniclip's servers
also accept MCCourier over WebSocket for the mobile realm is **unverified**.

**A JSON channel exists on some captures and it is not this protocol.** Frames whose body starts
with `{` are a mod-layer JSON channel with its own framing and its own operator backend. They are
recognised by the codec (`Frame.kind == "json"`) and deliberately ignored. See
[`agario-bot-farm.md` §4.2](agario-bot-farm.md#42-framing-4-byte-big-endian-length--utf-8-json) for
that channel's structure — it shares the 4-byte length prefix and nothing else.

---

## 2. The frame format

### 2.1 Wire framing

```
 0       4
 +-------+----------------------------------------+
 | len   | body  (exactly `len` bytes)            |
 +-------+----------------------------------------+
   uint32 big-endian
```

- The length prefix covers the **body only**. It is not encrypted, checksummed or MACed.
- A single TCP segment may contain several frames, and a frame may be **split across segments**. In
  the captures the 4-byte prefix arrives alone in one segment and the body in the next. A correct
  implementation is a streaming reassembler (`mccourier.FrameStream`).
- Frames are never interleaved *within* a direction; the two directions are independent streams.

### 2.2 The envelope (`agario.proto.envelope`)

| field | type | meaning |
|---|---|---|
| 1 | varint | sequence number — observed on some server→client compressed frames |
| 2 | varint | **content type**: `1` = compressed, `2` = plain |
| 3 | bytes | the request, uncompressed |
| 4 | bytes | the request, **zlib**-compressed |

Census over the whole of the proxy log (331 018 frames):

```
f1 (varint) present : 1 651
f2 (varint) present : 260 925   -> value 1: 1 811   value 2: 259 114
f3 (bytes)  present : 259 114
f4 (bytes)  present : 1 811
```

So:

- **content type 2** → the request is in **field 3**, uncompressed.
- **content type 1** → the request is in **field 4**, zlib-compressed (`78 9c` header).

The *same* logical message may be sent either way. Message 51 arrives as content type 1 (compressed)
in one capture and as content type 2 (plain) in another, and both decode identically. **A client
must handle both.**

> The zlib envelope carries the compressed request in **field 4**, not field 3. A field-3-only parser
> never sees an account login, because every account login uses the compressed form.

### 2.3 The request (`agario.proto.req`)

```
agario.proto.req {
  optional <message-specific fields> ...   // numbered 1..108
  optional req_type_enum type = 109;       // the message id
}
```

**Field 109 is the message id.** Worked example — a steering frame:

```
10 02                     envelope: f2 = 2 (plain)
1a 10                     envelope: f3, 16 bytes
  aa 03                   req: f53, length 10
    0a 15 <X f32> 1d <Y f32>              f53 = {f2: Y, f3: X}
  e8 06 32                req: f109 = 0x32 = 50
```

(`aa 03` → tag 426 → field 53; `e8 06` → tag 872 → field 109.)

### 2.4 Mapping a request to a concrete message

`req_type_enum` is a single **shared** enum used by both directions. The numeric value selects the
message type; the remaining request fields are that message's own fields.

The authoritative value→name table was extracted from the engine's C++ symbol table: Miniclip's
`MCCourier::NetworkInterface::receiveMessage` is templated on the enum value, so the mangled symbol
encodes both the numeric id and the message name. The result (68 values) is embedded in
`mccourier.MESSAGE_NAMES`; ids the engine does not name but the corpus observes are listed in
`mccourier.C2S_ONLY_IDS` and in §3 below.

The engine names **182** message types in total, via protobuf-lite's `agario.proto.<name>` type-name
strings. There are no embedded descriptors — this is protobuf-**lite** — so the schema cannot be
dumped from the binary and the *names* are all that is recoverable from it.

---

## 3. Message table

`req_type_enum` values, **direction**, **trigger** and **payload semantics**.
"engine name" = the name decoded from the engine symbol table (authoritative).
"corpus name" = the descriptive label used for client→server ids the engine does not name.

### 3.1 Client → server (observed)

| id | engine / corpus name | trigger | payload (req field) | count |
|---|---|---|---|---|
| 12 | corpus: keepalive_empty | periodic | *(none)* | 83 |
| 21 | engine: `udp_handshake` | arena entry | f51 = 24-char base64 token | 102 |
| 23 | corpus: keepalive_empty | periodic | *(none)* | 70 |
| 27 | corpus: client_config_tag | once | f99 = {f1: 10, f2: "UTCTP"} | 1 |
| 35 | corpus: quest_activation | once | f77 = a fixed quest-activation string | 1 |
| 40 | corpus: client_instance_id | session | f59 = "<serverId>.<epoch>" | 36 |
| 46 | corpus: device/settings update | after handshake | f34 = {f4:"en", f4:"BUTTON_POSITION_RIGHT", f4:"skin_empty"} | 1 |
| 49 | corpus: keepalive_empty | once | *(none)* | 1 |
| 50 | corpus: steer_direction | **every tick** | f53 = {f2: Y f32, f3: X f32} | 217 929 |
| 51 | schema: `login_request_encrypted` | login | f85 = {f1: "<credential>"} | 99 |
| 69 | corpus: empty_ack | periodic | f30 = *(empty)* | 49 |
| 70 | engine: `NetworkMessagePing` | periodic | f58 = {f2: value} | 104 |
| 74 | engine: `device_token_update` | once | f52 = token string | 69 |
| 76 | corpus: empty_ack | periodic | *(none)* | 70 |
| 95 | corpus: unknown_95 | rare | f62 | 13 |
| 99 | corpus: handshake_confirm | login | f10 = {f1: 1} | 1 |
| 104 | engine: `pong` | periodic | f104 = {f1: **nonce**} | 901 |
| 107 | corpus: daily_quest_ping | rare | f3 = "dailyQuest" | 1 |
| 110 | corpus: client_feature_flags | session | f96 = {f1: 13, f2: 0} | 117 |
| 111 | engine: `game_continue_update_request` | rare | f23 | 1 |
| 119 | corpus: login_handshake_request | login | f111 = *(empty)* | 104 |

Two rows deserve a note:

- **27** — field 99 is a general client-configuration block. The corpus shows it carrying
  `f1 = 10` and a fixed configuration tag in `f2`; the reference implementation puts a **party code**
  in `f1` instead. The field is the same; the value differs by client build. See §4.2.
- **40** — `f59.f1` is a per-session instance identifier of the form `<serverId>.<epoch>`.

### 3.2 Server → client (observed)

| id | engine name | trigger | payload (req field) | count |
|---|---|---|---|---|
| 5 | `game_session_highest_mass` | periodic | f12 | 560 |
| 8 | `game_over` | match end | f74 | 81 |
| 29 | `user_leagues_info_response` | after login | f60 = 1 |
| 33 | `reconnect` / arena redirect | server asks client to reconnect | f39 = {f1: bearer, f2: host, f3: port} | 48 |
| 37 | `user_party_create_response` | party create | f18 | 1 |
| 39 | `activate_quest_response` | quest | f97 | 1 |
| 42 | `login_response` | login | f76 = realm descriptor + **JWT (HS384)** | 70 |
| 44 | `server_going_offline` | shutdown | f95 | 1 |
| 45 | `game_arena_party_leaderboard_entries_updates` | arena | f14 | 118 |
| 52 | `game_enter_response` | arena entry | f1 | 123 |
| 56 | `game_continue_update_response` | continue | f26 | 1 |
| 59 | `user_season_state_response` | after login | f65 = a season slug | 69 |
| 60 | `user_rewards_token_response` | rewards | f19 | 13 |
| 70 | `NetworkMessagePing` | keepalive | f58 = {f2: **nonce echo**} | 912 |
| 82 | `game_arena_party_cell_updates` | arena | f8 | 4 |
| 83 | `user_adventure_state_response` | after login | f107 | 69 |
| 87 | `emoji_display_response` | cosmetic | f89 | 602 |
| 88 | `game_joined` | arena entry | f81 = initial arena state | 119 |
| 90 | `NetworkMessageArenaStateUpdate` | **every tick** | f48 = arena state | 102 572 |
| 97 | `disconnect` | server hangs up | f108 = {f1: 7} | 64 |
| 98 | `user_party_join_response` | party join | f41 = 1 |
| 102 | `game_arena_leaderboard` | arena | f25 | 5 536 |
| 104 | `pong` | keepalive | f104 = {f1: 0} | 99 |
| 105 | `update_user_settings_response` | settings | f75 | 1 |
| 106 | `connect_response` | **bootstrap → arena handoff** | f100 = arena host + region | 37 |
| 112 | `game_continue_info` | continue | f80 = 2 |
| 114 | `activate_timed_event_response` | event | f90 | 1 |
| 120 | `login_handshake_response_encrypted` | login | f112 = {f1: base64 → 32 bytes} | 99 |

### 3.3 Engine-named ids not present in the corpus

`1 offline_tle_quest_state_response`, `3 game_lobby_queue_update`, `4 offer_bundle_response`,
`7 user_stats_response`, `13 configuration_change`, `15 potions_update`,
`16 game_battle_royale_arena_phase`, `20 offline_tle_claim_side_quest_response`,
`22 wallet_updates`, `25 user_party_membership_update`, `28 daily_rewards_state_update`,
`30 user_leagues_pass_update`, `32 action_counters_update`,
`38 claim_gifts_response`, `39 activate_quest_response`, `43 activate_boost_response`,
`54 offline_tle_claim_main_quest_node_response`, `58 purchase_wallet_updates`,
`63 user_adventure_collect_response`, `67 inapp_purchase_response`,
`72 game_arena_event`, `75 user_season_claim_reward_response`,
`77 user_friend_list_update`, `78 game_arena_current_safe_area`,
`79 open_potion_for_product_response`, `81 content_management_system_update`,
`85 automation_request_update`, `91 realm_upgrade_response`, `93 soft_purchase_response`,
`96 brew_potion_for_slot_response`, `101 no_proper_response`,
`103 user_timed_event_updates`, `108 facebook_invitation_reward_updates`,
`109 open_potion_for_slot_response`, `111 game_continue_update_request`,
`112 game_continue_info`, `113 game_lobby_enter_response`,
`114 activate_timed_event_response`, `115 user_skins_create_response`,
`116 activate_reward_link_response`, `117 subscription_wallet_updates`.

---

## 4. The login sequence

### 4.1 Frame by frame

The smallest complete login in the corpus is a **new guest** login. Hex below is the **frame body**;
the 4-byte length prefix is omitted for readability.

| # | dir | msg | name | body hex |
|---|---|---|---|---|
| 1 | C2S | 70 | NetworkMessagePing | `10021a08d203021000e80646` |
| 2 | C2S | 119 | login_handshake_request | `10021a06e80677fa0600` |
| 3 | S2C | 104 | pong | `10021a08e80668c206020800` |
| 4 | S2C | 120 | login_handshake_response_encrypted | `10021a34e8067882072e…` |
| 5 | C2S | 51 | login_request_encrypted | `10021a4aaa05440a425967…` |
| 6 | C2S | 46 | (device/settings update) | `1001226a789c9bc4d4c9c…` (zlib) |
| 7 | C2S | 99 | (handshake confirm) | `10021a0752020801e80663` |
| 8 | C2S | 23 | (keepalive) | `10021a03e80617` |
| 9 | C2S | 21 | udp_handshake | `10021a209a031a0a18466d74…` |
| 10 | S2C | 42 | login_response | `1001229c07789c8d914d6fe3…` (zlib) |
| 11 | S2C | 105 | update_user_settings_response | `10021a9001e80669da0489010a…` |
| 12 | S2C | 59 | user_season_state_response | `10021a2ce8063b8a04260a240801…` |
| 13 | S2C | 29 | user_leagues_info_response | `10021a0ee8061de2030820012a…` |

Step by step:

1. **Ping** (70) — `req{ f58 = { f2: 0 }, f109: 70 }`. The client announces itself and starts the
   handshake.
2. **login_handshake_request** (119) — `req{ f111: <empty>, f109: 119 }`. Empty payload.
3. **pong** (104) from the server — `req{ f104 = { f1: 0 }, f109: 104 }`.
4. **login_handshake_response_encrypted** (120) from the server —
   `req{ f112 = { f1: "<44-char base64>" }, f109: 120 }`. The base64 decodes to **exactly 32 bytes**
   and is a **different value in every session**. It is the encrypted handshake blob; see
   [`credentials.md` §1](credentials.md#1-the-cipher-and-the-mode).
5. **login_request_encrypted** (51) from the client — `req{ f85 = { f1: "<credential>" },
   f109: 51 }`. The credential is an ASCII string of **66 bytes** for a guest login and **282 bytes**
   for an account login, in both cases two base64 halves separated by a CRLF. → §4.2 and
   [`credentials.md` §3](credentials.md#3-the-base64--crlf-convention).
6. **Device/settings update** (46), sent zlib-compressed (content type 1) —
   `req{ f34 = {...}, f109: 46 }`, carrying the client's device profile (language, button
   position, skin).
7. **handshake confirm** (99) — `req{ f10 = { f1: 1 }, f109: 99 }`.
8. **keepalive** (23) — empty request.
9. **udp_handshake** (21) — `req{ f51 = { f1: "<24-char base64>" }, f109: 21 }`, a 16-byte token for
   the arena's UDP side-channel.
10. **login_response** (42), zlib-compressed — `req{ f76 = {...}, f109: 42 }`. Decompressed it
    contains a realm/server descriptor with a base64 blob (host + realm id + token) and a **JWT**
    (its decoded bytes begin with an `HS384` header). That JWT is the bearer the client presents
    afterwards.
11–13. **Post-login state** — settings (105), season state (59), leagues info (29).

**The trailing frames are not required for the login response.** Message 42 arrives *before* the
device update, the confirm and the keepalive are all sent. A minimal client can send 70, 119, 51 and
wait for 42.

### 4.2 The handshake chain

The reference implementation (`Princeagar22/p`) drives the same sequence and documents it in its own
module docstring. The chain it implements — against the matchmaker, on the bootstrap port — is:

```
  C->S  70   {f58{f2:0}}                      -> S->C 104  {f104{...}}
  C->S 119   {f111{}}                         -> S->C 120  {f112{f1:<blob>}}
  C->S  51   {f85{f1:<credential>}, f109:51}  -> S->C  42  (login_response)
  C->S  23   (ack)
  C->S  27   {f99{f1:<party code>}}           -> S->C  98  (party lobby)
  C->S 110   {f96{f1:13, f2:""}}              -> S->C  33  (arena redirect)
```

Three things in that chain are worth carrying into any reimplementation:

- **The credential is minted between 119 and 51.** The server's `mt=120` blob selects the *shape* of
  the login plaintext; the client encrypts the matching shape and sends it in message 51. Sending a
  shape the matchmaker did not ask for is what produced a long run of silent refusals during
  development. See [`credentials.md` §4](credentials.md#4-mint-then-connect-the-choreography).
- **Message 110 precedes the arena redirect.** The feature-flag frame goes out on the bootstrap
  socket and the arena redirect comes back on the same socket.
- **Message 27 carries the party code** in field 99 for the reference client; the corpus build puts a
  configuration tag there instead (§3.1).

### 4.3 The arena redirect

Message 33 carries field 39, and field 39 has **three** sub-fields:

```
mt=33  { f39 { f1: <bearer>, f2: <host>, f3: <port> } }
```

**Only `f1` works as the bearer.** Putting the 157-character persist token in that slot is refused:
the server answers `mt=97 {f108{f1:2}}` (`disconnect`) and hangs up. The reference implementation
learned this the hard way and hard-codes the working field.

The arena socket is then opened to `f2`:`f3`, and the arena handshake continues with the bearer from
`f1`.

### 4.4 Steering

**Message 50** is the steering frame — 217 929 occurrences in the proxy log, i.e. **99.2 %** of all
219 795 client→server frames. It is, by a wide margin, the only high-rate client→server message.

```
 10 02                         envelope: content type 2 (plain)
 1a 10                         envelope: f3, 16 bytes
   aa 03                       req: f53
     0a 15 <Y:f32 LE>          f53.f2   direction, VERTICAL
     1d 00 00 00 00            f53.f3   direction, HORIZONTAL
   e8 06 32                    req: f109 = 50
```

> **Field order: field 2 is the vertical component and field 3 is the horizontal component.**
> This was **wrong** in the first version of the codec — the two were swapped. The reference client
> settles it: it emits `mt=50 {f53{f2: Y, f3: X}}`. `mccourier.build_steer(dx, dy)` keeps its public
> signature and puts `dy` in field 2 and `dx` in field 3. See
> [`credentials.md` §7](credentials.md#7-the-steering-correction) for the full correction.

The direction is a **unit-ish float pair**. A captured idle frame (both components zero) is
`10021a10aa030a15000000001d00000000e80632`.

**Tick rate.** In the longest continuous active run in the corpus (50 646 steering frames over
1 085.6 s) the client sustained **≈46.7 steering frames/second**; the median inter-frame gap is
**11.0 ms** (p10 = 0 ms — frames are also emitted in bursts, p90 = 43 ms). The effective tick rate is
therefore on the order of **45–90 Hz**, not a fixed 20 Hz. **Unverified** whether the server samples
the direction at a lower rate. The reference implementation uses a fixed 20 Hz tick, which is
comfortably inside the observed band.

An optional per-connection sequence number can be carried as field 1 inside field 53; some client
builds use it, and the corpus contains both forms.

### 4.5 The 32-bit nonce

Separately from the credential, the client sends a 32-bit nonce in **message 104**, field 104 field 1,
and the server echoes the identical value in **message 70**, field 58 field 2:

```
C2S 104 : f104.f1 = <nonce>
S2C  70 : f58.f2  = <same nonce>
```

`mccourier.extract_nonce()` implements this. The value is ~1.61 × 10⁹ — neither a Unix time for the
capture dates nor obviously sequential, so its nature is **unverified**.

### 4.6 Replaying a login

The corpus contains **replayable** client→server byte sequences: a complete 47-frame new-guest login
and a 4-frame login, both extractable straight out of the captures. Replaying them to a bootstrap host
and looking for a login blob in the replies works.

That is the historical reason the credential was worth solving: replay sidesteps it entirely — but a
replayed identity is a *captured* identity, and captured identities expire (§5.2 of
[`reference-repo-analysis.md`](reference-repo-analysis.md#52-the-stale-token-signature)).

---

## 5. Arena state and cadence

**Message 90** (`NetworkMessageArenaStateUpdate`), field 48 = the state. 102 572 such frames in the
corpus (101 112 uncompressed + 1 460 zlib-compressed).

Top-level field numbers observed inside field 48: **2, 3, 4, 5, 6, 7**.
`f5` is a varint counter (e.g. 2 875 in the largest sample — plausibly the server tick).
`f6` is a **repeated 34-byte entity record** (one per cell/player).

Inside each `f6` record sits a 16-byte opaque blob and a 4-byte ASCII name fragment. The exact field
semantics of the arena state are **unverified** — the schema is protobuf-lite with no embedded
descriptors, so field numbers cannot be resolved to names from the binary.

| message | direction | count in corpus | role |
|---|---|---|---|
| 70 NetworkMessagePing | both | 104 C2S / 912 S2C | keepalive; the S2C variant also echoes the nonce |
| 104 pong | both | 901 C2S / 99 S2C | keepalive; the C2S variant also carries the nonce |
| 23 / 12 / 49 / 76 | C2S | 70 / 83 / 1 / 70 | empty requests, periodic keepalive |
| 90 ArenaStateUpdate | S2C | 102 572 | the match state stream |

---

## 6. Feed and split — still unverified

**Neither appears as a distinct client→server message in this corpus.**

- The schema contains `agario.proto.game_arena_player_shoot_mass` and
  `agario.proto.game_arena_player_split`.
- The corpus contains **no** client→server frame whose shape is not already accounted for by the
  21 client→server shapes in §3.1. The captured client never fed and never split — it only steered.
- Consequently the request ids for "shoot mass" and "split" are **unknown**, and it is unknown
  whether they are separate messages, sub-messages of message 50, or carried in a wrapper like the
  message-99 "handshake confirm".

The next step is a capture in which the human player feeds and splits, diffed against a
steering-only baseline.

---

## 7. What is encrypted, and what is not

* The transport is plain TCP; the 4-byte length prefix and the whole envelope are clear.
* The `content type 1` payload is **zlib-compressed, not encrypted** (`78 9c` magic, and it
  decompresses to a valid `agario.proto.req`).
* Every one of the 331 018 frames in the proxy log decodes to a well-formed protobuf request.

So there is **no transport-layer cipher**. The only opaque material is inside two messages:

| message | field | what it is |
|---|---|---|
| 120 | f112.f1 | a 44-char base64 string → 32 bytes: the **encrypted handshake blob**, a fresh value per session |
| 51 | f85.f1 | the **credential**: 66 bytes (guest) or 282 bytes (account) of ASCII |

Both are AES-128-CBC under a single **static** key. The cipher, the plaintext shapes, the base64/CRLF
convention and the evidence that the key is correct are all in
[`credentials.md`](credentials.md).

The original framing of this problem was the reverse of the truth: the 32 bytes from message 120 were
assumed to be *the* key, and a long series of sweeps against that assumption failed. The key is not
in message 120 at all.

---

## 8. Open questions

1. **What are the message ids for feed and split?** §6.
2. **Are the arena-state field numbers mappable to names?** Not from the binary — the schema is
   protobuf-lite without descriptors. It would need the server-side `.proto`.
3. **Is the message-120 blob used for anything else?** It is delivered, and the credential path uses
   it only to select the login shape. Nothing else in the captured stream appears to consume it.
4. **What exactly is in message 42's realm descriptor?** The base64 blob decodes to a host, a realm
   id and a token; the split between them is **unverified**.
5. **Does Miniclip check the client's signing certificate or device attestation?** The login carries
   no obvious device attestation beyond the client token and the device profile in message 46.
6. **What is the 32-bit nonce?** §4.5.
7. **Does the arena socket accept MCCourier over WebSocket?** §1.3.

---

## Appendix A — the companion codec

[`scripts/protocol/mccourier.py`](../scripts/protocol/mccourier.py) is stdlib-only and implements
everything above:

| function | what it does |
|---|---|
| `parse_fields`, `field_dict`, `read_varint`, `write_varint`, `encode_fields` | the protobuf-lite wire codec |
| `FrameStream` | the streaming reassembler — the piece that matters for a live socket |
| `parse_frames`, `iter_log_frames`, `iter_pcap_frames` | three front-ends: a byte buffer, a proxy-log transcript and a classic pcap file |
| `build_request`, `build_envelope`, `frame_bytes` | the builders |
| `build_steer(dx, dy)` | message 50 — field 2 = vertical, field 3 = horizontal |
| `build_ping(value)` | message 70 |
| `extract_handshake_key`, `extract_nonce` | the two session values worth pulling out of a capture |
| `MESSAGE_NAMES`, `C2S_ONLY_IDS`, `message_name` | the name tables |
| `MCCourierClient` | a minimal blocking client over plain TCP |

Two builder rules that are easy to get wrong and are documented in the code:

- **`build_envelope(seq=…)` must be left at `None`.** The real client never sends the envelope
  sequence field; every captured frame starts with `10 02` (content type) followed immediately by
  `1a <len>` (the request) or `22 <len>` (the compressed request). Passing a value adds field 1 to
  the envelope and makes the frame no longer byte-exact.
- **`build_steer` puts `dy` in field 2 and `dx` in field 3.** §4.4.

The credential itself is not built here — see [`scripts/cred/`](../scripts/cred/) and
[`credentials.md`](credentials.md).

---

*Research notes. The game publisher, the authors of any referenced project and the operator of any
referenced service are not affiliated with this work. Reverse engineering was performed on artefacts
the researcher already had in their possession; no access control was bypassed and no service was
attacked.*
