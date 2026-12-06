r"""MCCourier codec for the Miniclip mobile agar.io (com.miniclip.agar.io) wire protocol.

Dependency-free (stdlib only).  Implements just enough of protobuf-lite's wire
format to decode the Miniclip ``agario.proto`` envelopes that MCCourier puts on
the wire, plus the framing used by the game engine's TCP transport.

Framing (verified against the corpus, see ``docs/protocol-mccourier.md`` §2):

    +------------------+------------------------------------------+
    | uint32 BE length | body (exactly `length` bytes)            |
    +------------------+------------------------------------------+

The body is an ``agario.proto.envelope`` protobuf:

    field 1  varint   sequence number   (observed on S2C compressed frames)
    field 2  varint   content type      2 = protobuf body, 1 = zlib body
    field 3  bytes    uncompressed request   (content type 2)
    field 4  bytes    zlib-compressed request (content type 1)

A request is an ``agario.proto.req`` protobuf:

    field 109 varint  req_type_enum   -- the message id
    field N   ...     payload fields of the concrete message

Transport note: the arena/bootstrap sockets are *plain TCP*; there is no TLS
and no WebSocket on this path.  Frames that arrive as raw JSON (``{``-prefixed
body) belong to the mod-layer JSON channel, not to Miniclip -- see
``docs/protocol-mccourier.md`` §1.

Companion documents:

  * ``docs/protocol-mccourier.md``  -- the wire specification this codec implements
  * ``docs/credentials.md``         -- the ``mt=51`` credential (this codec does not
                                       mint or decrypt it; see ``scripts/cred/``)
  * ``scripts/_paths.py``           -- the repository-relative path anchors

Usage::

    from mccourier import iter_log_frames, parse_frames, Frame

    for fr in iter_log_frames(str(CAPTURES_DIR / "proxy_raw.log")):
        print(fr.direction, fr.req_id, fr.name, fr.summary())

    frames = parse_frames(open("dump.bin","rb").read(), direction="C2S")
"""

from __future__ import annotations

import base64
import binascii
import json
import os
import struct
import sys
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, Iterator, List, Optional, Sequence, Tuple

# ---------------------------------------------------------------------------
# repository-relative path anchors
# ---------------------------------------------------------------------------
# The codec is stdlib-only, but it still resolves its inputs relative to the
# repository root rather than to an absolute path on one research machine.  The
# canonical anchors live in ``scripts/_paths.py``; the fallback below keeps this
# module usable as a standalone drop-in.

_HERE = Path(__file__).resolve().parent
if str(_HERE.parent) not in sys.path:
    sys.path.insert(0, str(_HERE.parent))

try:  # pragma: no cover - trivial import shim
    from _paths import CAPTURES_DIR, OUT_DIR, REPO_ROOT, SAMPLES_DIR  # noqa: F401
except ImportError:  # pragma: no cover - standalone use
    REPO_ROOT = _HERE.parent.parent
    SAMPLES_DIR = Path(os.environ.get("AGARIO_SAMPLES_DIR", REPO_ROOT / "samples")).expanduser()
    CAPTURES_DIR = Path(os.environ.get("AGARIO_CAPTURES_DIR", REPO_ROOT / "captures")).expanduser()
    OUT_DIR = REPO_ROOT / "out"

__all__ = [
    "Frame",
    "FrameStream",
    "MCCourierClient",
    "parse_frames",
    "iter_log_frames",
    "iter_pcap_frames",
    "parse_fields",
    "field_dict",
    "read_varint",
    "write_varint",
    "encode_fields",
    "build_request",
    "build_envelope",
    "build_steer",
    "build_ping",
    "frame_bytes",
    "extract_handshake_key",
    "extract_nonce",
    "message_name",
    "MESSAGE_NAMES",
    "C2S_ONLY_IDS",
    "CONTENT_PROTOBUF",
    "CONTENT_ZLIB",
    "REQ_TYPE_ENUM_FIELD",
]

# ---------------------------------------------------------------------------
# constants
# ---------------------------------------------------------------------------

CONTENT_PROTOBUF = 2
CONTENT_ZLIB = 1

#: field number of ``req_type_enum`` inside ``agario.proto.req``
REQ_TYPE_ENUM_FIELD = 109

#: field numbers inside ``agario.proto.envelope``
ENV_SEQ = 1
ENV_CONTENT_TYPE = 2
ENV_REQUEST = 3
ENV_COMPRESSED = 4

#: ``req_type_enum`` -> protobuf message struct name.
#:
#: Extracted from the game engine's C++ symbol table: Miniclip's MCCourier
#: ``NetworkInterface::receiveMessage`` is templated on the enum value, so the
#: mangled symbol names encode both the numeric id and the message name.
#: Regenerate with ``_extract_enum_map.py``.
MESSAGE_NAMES: Dict[int, str] = {
    1: "offline_tle_quest_state_response",
    3: "game_lobby_queue_update",
    4: "offer_bundle_response",
    5: "game_session_highest_mass",
    7: "user_stats_response",
    8: "game_over",
    13: "configuration_change",
    15: "potions_update",
    16: "game_battle_royale_arena_phase",
    20: "offline_tle_claim_side_quest_response",
    21: "udp_handshake",
    22: "wallet_updates",
    25: "user_party_membership_update",
    28: "daily_rewards_state_update",
    29: "user_leagues_info_response",
    30: "user_leagues_pass_update",
    32: "action_counters_update",
    33: "reconnect",
    37: "user_party_create_response",
    38: "claim_gifts_response",
    39: "activate_quest_response",
    42: "login_response",
    43: "activate_boost_response",
    44: "server_going_offline",
    45: "game_arena_party_leaderboard_entries_updates",
    52: "game_enter_response",
    54: "offline_tle_claim_main_quest_node_response",
    56: "game_continue_update_response",
    58: "purchase_wallet_updates",
    59: "user_season_state_response",
    60: "user_rewards_token_response",
    63: "user_adventure_collect_response",
    67: "inapp_purchase_response",
    70: "NetworkMessagePing",
    72: "game_arena_event",
    74: "device_token_update",
    75: "user_season_claim_reward_response",
    77: "user_friend_list_update",
    78: "game_arena_current_safe_area",
    79: "open_potion_for_product_response",
    81: "content_management_system_update",
    82: "game_arena_party_cell_updates",
    83: "user_adventure_state_response",
    85: "automation_request_update",
    87: "emoji_display_response",
    88: "game_joined",
    90: "NetworkMessageArenaStateUpdate",
    91: "realm_upgrade_response",
    93: "soft_purchase_response",
    96: "brew_potion_for_slot_response",
    97: "disconnect",
    98: "user_party_join_response",
    101: "no_proper_response",
    102: "game_arena_leaderboard",
    103: "user_timed_event_updates",
    104: "pong",
    105: "update_user_settings_response",
    106: "connect_response",
    108: "facebook_invitation_reward_updates",
    109: "open_potion_for_slot_response",
    111: "game_continue_update_request",
    112: "game_continue_info",
    113: "game_lobby_enter_response",
    114: "activate_timed_event_response",
    115: "user_skins_create_response",
    116: "activate_reward_link_response",
    117: "subscription_wallet_updates",
    120: "login_handshake_response_encrypted",
}

#: message ids observed in the corpus that the engine symbol table does not
#: name (client->server traffic; no ``receiveMessage`` handler exists for them).
#: Names below are descriptive only -- see ``docs/protocol-mccourier.md`` §3.
C2S_ONLY_IDS: Dict[int, str] = {
    12: "keepalive_empty",
    23: "keepalive_empty",
    27: "client_config_tag",
    35: "quest_activation",
    40: "client_instance_id",
    49: "keepalive_empty",
    50: "steer_direction",
    69: "empty_ack",
    76: "empty_ack",
    99: "handshake_confirm",
    107: "daily_quest_ping",
    110: "client_feature_flags",
    119: "login_handshake_request",
}


def message_name(req_id: Optional[int]) -> str:
    """Best-known human name for a ``req_type_enum`` value."""
    if req_id is None:
        return "<no-req-id>"
    if req_id in MESSAGE_NAMES:
        return MESSAGE_NAMES[req_id]
    if req_id in C2S_ONLY_IDS:
        return C2S_ONLY_IDS[req_id]
    return f"unknown_{req_id}"


# ---------------------------------------------------------------------------
# minimal protobuf-lite wire codec
# ---------------------------------------------------------------------------


def read_varint(buf: bytes, pos: int) -> Tuple[int, int]:
    """Read a base-128 varint.  Returns ``(value, new_pos)``."""
    result = 0
    shift = 0
    while True:
        if pos >= len(buf):
            raise ValueError("truncated varint")
        byte = buf[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return result, pos
        shift += 7
        if shift > 70:
            raise ValueError("varint too long")


def write_varint(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def parse_fields(buf: bytes) -> List[Tuple[int, int, Any]]:
    """Decode a protobuf message into ``[(field_number, wire_type, value)]``.

    wire types: 0=varint, 1=fixed64, 2=bytes, 5=fixed32.
    Unknown wire types stop the scan (protobuf-lite also stops there).
    """
    fields: List[Tuple[int, int, Any]] = []
    pos = 0
    end = len(buf)
    while pos < end:
        try:
            tag, pos = read_varint(buf, pos)
        except ValueError:
            break
        number, wire = tag >> 3, tag & 7
        if number == 0:
            break
        if wire == 0:
            try:
                value, pos = read_varint(buf, pos)
            except ValueError:
                break
            fields.append((number, wire, value))
        elif wire == 1:
            if pos + 8 > end:
                break
            fields.append((number, wire, buf[pos: pos + 8]))
            pos += 8
        elif wire == 2:
            try:
                length, pos = read_varint(buf, pos)
            except ValueError:
                break
            if pos + length > end:
                break
            fields.append((number, wire, buf[pos: pos + length]))
            pos += length
        elif wire == 5:
            if pos + 4 > end:
                break
            fields.append((number, wire, buf[pos: pos + 4]))
            pos += 4
        else:
            break
    return fields


def field_dict(fields: Sequence[Tuple[int, int, Any]]) -> Dict[int, List[Any]]:
    """Group parsed fields by field number (fields may repeat)."""
    out: Dict[int, List[Any]] = {}
    for number, _wire, value in fields:
        out.setdefault(number, []).append(value)
    return out


def _try_utf8(raw: bytes) -> Optional[str]:
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return None


# ---------------------------------------------------------------------------
# frame model
# ---------------------------------------------------------------------------


@dataclass
class Frame:
    """One MCCourier frame."""

    direction: str                      # "C2S" / "S2C" / "?"
    ts: float = 0.0
    raw: bytes = b""                   # frame body (length prefix stripped)
    length: int = 0                    # declared length from the prefix
    content_type: Optional[int] = None
    seq: Optional[int] = None
    req_id: Optional[int] = None
    kind: str = "unknown"              # proto | zlib | json | unknown
    envelope_fields: Dict[int, List[Any]] = field(default_factory=dict)
    req_fields: Dict[int, List[Any]] = field(default_factory=dict)
    payload: bytes = b""               # decompressed request bytes
    json: Optional[Any] = None
    source: str = ""                   # provenance (log line no., pcap, ...)
    truncated: bool = False

    # -- convenience ------------------------------------------------------
    @property
    def name(self) -> str:
        return message_name(self.req_id)

    @property
    def is_encrypted(self) -> bool:
        """True only if the payload is opaque ciphertext we cannot decode.

        Nothing in the corpus is encrypted *at the transport layer* (the
        arena sockets are plain TCP).  The only opaque blobs are the
        credential carried by message 51 and the 32-byte key material in
        message 120 -- see ``docs/credentials.md``.
        """
        return self.kind == "opaque"

    def get(self, number: int) -> Any:
        """First value of a request field, or None."""
        values = self.req_fields.get(number)
        return values[0] if values else None

    def summary(self, max_len: int = 48) -> str:
        """One-line human summary."""
        if self.kind == "json":
            text = json.dumps(self.json, separators=(",", ":"))
            return f"json {text[:max_len]}"
        if self.kind == "unknown":
            return f"unparsed body {self.raw[:max_len].hex()}"
        parts = [f"msg={self.req_id} ({self.name})"]
        for number, values in sorted(self.req_fields.items()):
            if number == REQ_TYPE_ENUM_FIELD:
                continue
            for value in values:
                if isinstance(value, bytes):
                    text = _try_utf8(value)
                    if text and all(32 <= ord(c) < 127 or c in "\r\n\t" for c in text):
                        parts.append(f"f{number}={text!r}")
                    else:
                        parts.append(f"f{number}={value.hex()[:max_len]}")
                else:
                    parts.append(f"f{number}={value}")
        return " ".join(parts)


# ---------------------------------------------------------------------------
# envelope decoding
# ---------------------------------------------------------------------------


def decode_envelope(frame: Frame) -> Frame:
    """Populate ``frame`` from its raw body.  Mutates and returns the frame."""
    body = frame.raw
    if body[:1] == b"{":
        # SharkMod mod-layer JSON channel (NOT the Miniclip protocol).
        frame.kind = "json"
        try:
            frame.json = json.loads(body.decode("utf-8"))
        except Exception:
            frame.kind = "unknown"
        return frame

    fields = parse_fields(body)
    if not fields:
        frame.kind = "unknown"
        return frame
    grouped = field_dict(fields)
    frame.envelope_fields = grouped

    seq = grouped.get(ENV_SEQ)
    frame.seq = seq[0] if seq else None
    ctypes = grouped.get(ENV_CONTENT_TYPE)
    frame.content_type = ctypes[0] if ctypes else None

    compressed = grouped.get(ENV_COMPRESSED)
    request = grouped.get(ENV_REQUEST)

    if frame.content_type == CONTENT_ZLIB and compressed:
        blob = compressed[0]
        try:
            frame.payload = zlib.decompress(blob)
            frame.kind = "zlib"
        except zlib.error:
            frame.payload = blob
            frame.kind = "opaque"
    elif request:
        frame.payload = request[0]
        frame.kind = "proto"
    elif compressed:
        frame.payload = compressed[0]
        frame.kind = "opaque"
    else:
        frame.kind = "unknown"

    req_fields = parse_fields(frame.payload) if frame.payload else []
    frame.req_fields = field_dict(req_fields)
    ids = frame.req_fields.get(REQ_TYPE_ENUM_FIELD)
    frame.req_id = ids[0] if ids else None
    return frame


def build_frame(direction: str, body: bytes, ts: float = 0.0, source: str = "") -> Frame:
    """Create and decode a :class:`Frame` from a raw body."""
    frame = Frame(direction=direction, ts=ts, raw=body, length=len(body), source=source)
    return decode_envelope(frame)


# ---------------------------------------------------------------------------
# stream reassembly
# ---------------------------------------------------------------------------


class FrameStream:
    """Reassembles MCCourier frames from a byte stream.

    A single TCP segment may contain several frames, and a single frame may be
    split across several segments (observed in ``newguest_login.pcap``:
    the 4-byte length prefix arrived in one segment and the body in the next).
    Keep one instance per direction.
    """

    def __init__(self, direction: str = "?"):
        self.direction = direction
        self._buf = bytearray()
        self._ts = 0.0
        self._source = ""

    def feed(self, data: bytes, ts: float = 0.0, source: str = "") -> Iterator[Frame]:
        """Feed bytes, yield every complete frame that becomes available."""
        if data:
            self._buf.extend(data)
            self._ts = ts
            self._source = source
        while True:
            if len(self._buf) < 4:
                return
            (length,) = struct.unpack_from(">I", self._buf, 0)
            if length == 0 or length > 16 * 1024 * 1024:
                # Not a length prefix we understand -> resynchronise.
                self._buf.clear()
                return
            if len(self._buf) < 4 + length:
                return
            body = bytes(self._buf[4: 4 + length])
            del self._buf[: 4 + length]
            yield build_frame(self.direction, body, self._ts, self._source)

    @property
    def pending(self) -> int:
        """Bytes buffered waiting for the rest of a frame."""
        return len(self._buf)


# ---------------------------------------------------------------------------
# front-ends
# ---------------------------------------------------------------------------


def parse_frames(data: bytes, direction: str = "?", ts: float = 0.0) -> List[Frame]:
    """Parse every complete frame out of ``data``."""
    stream = FrameStream(direction)
    return list(stream.feed(data, ts))


def iter_log_frames(path: str, directions: Sequence[str] = ("C2S", "S2C")) -> Iterator[Frame]:
    """Iterate frames from a ``proxy_raw.log``-style capture.

    Each line is ``<unix-ts> <C2S|S2C> <hex>`` and holds the payload of one
    captured TCP segment (possibly several frames, possibly half a frame).
    """
    streams = {d: FrameStream(d) for d in directions}
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        for lineno, line in enumerate(handle, 1):
            parts = line.split(" ", 2)
            if len(parts) != 3:
                continue
            try:
                ts = float(parts[0])
            except ValueError:
                continue
            direction = parts[1].strip()
            hexs = parts[2].strip()
            if direction not in streams:
                continue
            try:
                data = bytes.fromhex(hexs)
            except ValueError:
                continue
            for frame in streams[direction].feed(data, ts, f"{path}:{lineno}"):
                yield frame


def iter_pcap_frames(path: str, port: int = 9000, directions: Sequence[str] = ("C2S", "S2C")) -> Iterator[Frame]:
    """Iterate frames from a classic pcap file (no external deps).

    Supports Ethernet (linktype 1) and LINUX_SLL / LINUX_SLL2 (113 / 276).
    TCP payloads are reassembled per 4-tuple, then split into MCCourier frames.
    """
    data = open(path, "rb").read()
    if len(data) < 24:
        return
    magic = data[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        endian = "<"
    elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        endian = ">"
    else:
        raise ValueError(f"{path}: not a classic pcap file (magic={magic.hex()})")
    linktype = struct.unpack_from(endian + "I", data, 20)[0]

    # (src, sport, dst, dport) -> (direction, bytearray)
    streams: Dict[Tuple[str, int, str, int], Tuple[str, bytearray]] = {}
    off = 24
    while off + 16 <= len(data):
        ts_sec, ts_usec, incl, _orig = struct.unpack(endian + "IIII", data[off: off + 16])
        pkt = data[off + 16: off + 16 + incl]
        off += 16 + incl
        if linktype == 1:
            if len(pkt) < 14:
                continue
            ethertype = struct.unpack_from(">H", pkt, 12)[0]
            ip = pkt[14:]
        elif linktype in (113, 276):
            if len(pkt) < 20:
                continue
            ethertype = struct.unpack_from(">H", pkt, 14)[0]
            ip = pkt[20:]
        else:
            raise ValueError(f"{path}: unsupported linktype {linktype}")
        if ethertype != 0x0800 or len(ip) < 20:
            continue
        ihl = (ip[0] & 0x0F) * 4
        if ip[9] != 6:
            continue
        l4 = ip[ihl:]
        if len(l4) < 20:
            continue
        sport, dport = struct.unpack_from(">HH", l4, 0)
        if port and dport != port and sport != port:
            continue
        doff = (l4[12] >> 4) * 4
        payload = l4[doff:]
        if not payload:
            continue
        src = ".".join(str(b) for b in ip[12:16])
        dst = ".".join(str(b) for b in ip[16:20])
        key = (src, sport, dst, dport)
        if key not in streams:
            direction = "C2S" if dport == port else "S2C"
            streams[key] = (direction, bytearray())
        streams[key][1].extend(payload)

    for direction, buf in streams.values():
        stream = FrameStream(direction)
        for frame in stream.feed(bytes(buf), 0.0, path):
            yield frame


# ---------------------------------------------------------------------------
# session key material
# ---------------------------------------------------------------------------


def extract_handshake_key(frames: Iterable[Frame]) -> Optional[bytes]:
    """Return the 32-byte key carried by message 120.

    Message 120 (``login_handshake_response_encrypted``) holds a base64 string
    in field 112 that decodes to exactly 32 bytes -- AES-256 sized key
    material.  It is delivered by the *server*, so it can only protect traffic
    that follows the handshake.
    """
    for frame in frames:
        if frame.req_id != 120:
            continue
        blob = frame.get(112)
        if isinstance(blob, bytes):
            inner = field_dict(parse_fields(blob))
            values = inner.get(1)
            if values and isinstance(values[0], bytes):
                try:
                    return base64.b64decode(values[0], validate=True)
                except binascii.Error:
                    return None
    return None


def extract_nonce(frames: Iterable[Frame]) -> Optional[int]:
    """Return the client nonce carried by message 104.

    The client sends message 104 with field 104 = {field 1: <32-bit nonce>};
    the server echoes the very same value back in message 70 field 58
    (field 2).  Evidence: proxy_raw.log C2S frame
    ``10021a0cc2060608d4d3aa8006e80668`` vs S2C frame
    ``10021a0ce80646d2030610d4d3aa8006`` -- both carry 1610612572.
    """
    for frame in frames:
        if frame.direction != "C2S" or frame.req_id != 104:
            continue
        blob = frame.get(104)
        if isinstance(blob, bytes):
            inner = field_dict(parse_fields(blob))
            values = inner.get(1)
            if values:
                return values[0]
    return None


# ---------------------------------------------------------------------------
# frame construction
# ---------------------------------------------------------------------------


def encode_fields(fields: Iterable[Tuple[int, Any]]) -> bytes:
    """Encode ``(field_number, value)`` pairs as a protobuf message.

    ``int`` -> varint, ``bytes`` -> length-delimited, ``float`` -> fixed32
    (little endian), ``bool`` -> varint, ``str`` -> utf-8 length-delimited.
    """
    out = bytearray()
    for number, value in fields:
        if isinstance(value, bool):
            out += write_varint(number << 3 | 0)
            out += write_varint(1 if value else 0)
        elif isinstance(value, int):
            out += write_varint(number << 3 | 0)
            out += write_varint(value)
        elif isinstance(value, float):
            out += write_varint(number << 3 | 5)
            out += struct.pack("<f", value)
        elif isinstance(value, str):
            raw = value.encode("utf-8")
            out += write_varint(number << 3 | 2)
            out += write_varint(len(raw))
            out += raw
        elif isinstance(value, (bytes, bytearray)):
            out += write_varint(number << 3 | 2)
            out += write_varint(len(value))
            out += bytes(value)
        else:
            raise TypeError(f"cannot encode {type(value)!r}")
    return bytes(out)


def build_request(req_id: int, fields: Iterable[Tuple[int, Any]] = ()) -> bytes:
    """Build the body of an ``agario.proto.req`` for message ``req_id``.

    ``agario.proto.req`` carries the concrete message's own fields plus
    field 109 = ``req_type_enum``.
    """
    return encode_fields(list(fields) + [(REQ_TYPE_ENUM_FIELD, req_id)])


def build_envelope(content_type: int, request: bytes, seq: Optional[int] = None) -> bytes:
    """Build an ``agario.proto.envelope`` body.

    ``content_type`` 2 -> the request travels uncompressed in field 3;
    ``content_type`` 1 -> the request is zlib compressed into field 4.

    .. warning::
       **Leave ``seq`` as ``None``.**  The real client never sends the
       envelope sequence field (``ENV_SEQ``): every captured frame starts
       with ``10 02`` (content type) followed immediately by ``1a <len>``
       (the request) and the zlib variant with ``22 <len>``.  Passing a
       value adds field 1 to the envelope and changes the bytes on the wire,
       so the resulting frame is no longer byte-exact against the captures.
       The parameter exists only for experiments.
    """
    if content_type == CONTENT_ZLIB:
        return encode_fields([(ENV_CONTENT_TYPE, content_type),
                              (ENV_COMPRESSED, zlib.compress(request))])
    out = [(ENV_CONTENT_TYPE, content_type)]
    if seq is not None:
        out.append((ENV_SEQ, seq))
    out.append((ENV_REQUEST, request))
    return encode_fields(out)


def frame_bytes(body: bytes) -> bytes:
    """Prefix a frame body with its 4-byte big-endian length."""
    return struct.pack(">I", len(body)) + body


def build_steer(dx: float, dy: float, seq: Optional[int] = None) -> bytes:
    """Build the complete C2S steering frame (message 50).

    Layout observed 217,929 times in the capture corpus::

        10 02 1a 10 aa 03 0a 15 <dx:f32 LE> 1d <dy:f32 LE> e8 06 32

    i.e. envelope(content_type=2) -> req{ field 53 = {field 2: dy,
    field 3: dx}, field 109 = 50 }.  With ``seq`` the field 53 message also
    carries field 1 = sequence number.

    .. warning::
       **Field order: field 2 is VERTICAL (y), field 3 is HORIZONTAL (x).**
       This was wrong in the first version of this codec.  The public
       reference implementation (``Princeagar22/p``, ``pkt_joy``) uses
       ``mt=50 {f53{f2: Y, f3: X}}``, i.e. the opposite of what the docstring
       above originally claimed.  ``dx`` therefore goes into field 3 and
       ``dy`` into field 2.  The public signature is unchanged
       (``build_steer(dx, dy)``); only the wire order was swapped.
       See ``docs/credentials.md`` §7 and ``docs/protocol-mccourier.md`` §4.4.
    """
    inner = []
    if seq is not None:
        inner.append((1, seq))
    inner.append((2, dy))          # field 2 = vertical  (was dx)
    inner.append((3, dx))          # field 3 = horizontal (was dy)
    request = build_request(50, [(53, encode_fields(inner))])
    return frame_bytes(build_envelope(CONTENT_PROTOBUF, request))


def build_ping(value: int = 0) -> bytes:
    """Build the C2S ping frame (message 70): req{field 58 = {field 2: v}}."""
    request = build_request(70, [(58, encode_fields([(2, value)]))])
    return frame_bytes(build_envelope(CONTENT_PROTOBUF, request))


# ---------------------------------------------------------------------------
# minimal client
# ---------------------------------------------------------------------------


class MCCourierClient:
    """Minimal blocking MCCourier client over plain TCP.

    The arena/bootstrap sockets are plain TCP with no TLS and no WebSocket, so
    a client is just a socket plus the frame codec.
    """

    def __init__(self, host: str, port: int = 9000, timeout: float = 10.0):
        self.host = host
        self.port = port
        self.timeout = timeout
        self._sock = None
        self._stream: Optional[FrameStream] = None

    def connect(self):
        import socket

        self._sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
        self._sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self._stream = FrameStream("C2S")
        return self

    def close(self):
        if self._sock is not None:
            self._sock.close()
            self._sock = None

    def __enter__(self):
        return self.connect()

    def __exit__(self, *exc):
        self.close()

    def send_raw(self, data: bytes):
        assert self._sock is not None, "client is not connected"
        self._sock.sendall(data)

    def send_frame(self, body: bytes):
        self.send_raw(frame_bytes(body))

    def recv_frames(self, timeout: Optional[float] = None) -> List[Frame]:
        """Read whatever frames are available (non-blocking-ish)."""
        import socket

        assert self._sock is not None and self._stream is not None, "client is not connected"
        frames: List[Frame] = []
        if timeout is not None:
            self._sock.settimeout(timeout)
        try:
            while True:
                data = self._sock.recv(262144)
                if not data:
                    break
                for frame in self._stream.feed(data):
                    frame.direction = "S2C"
                    frames.append(frame)
                if timeout is None:
                    break
        except socket.timeout:
            pass
        return frames

    def wait_for(self, req_id: int, timeout: float = 10.0) -> Optional[Frame]:
        """Wait for the next frame with ``req_type_enum == req_id``."""
        import time

        deadline = time.time() + timeout
        while time.time() < deadline:
            for frame in self.recv_frames(timeout=max(0.05, deadline - time.time())):
                if frame.req_id == req_id:
                    return frame
        return None


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def _format_table(frames: Sequence[Frame], limit: int = 50) -> str:
    lines = []
    lines.append(f"{'#':>5}  {'ts':>12}  {'dir':4}  {'len':>5}  {'type':>5}  "
                 f"{'msg':>4}  {'name':<38} payload")
    lines.append("-" * 120)
    for index, frame in enumerate(frames[:limit], 1):
        lines.append(
            f"{index:>5}  {frame.ts:>12.3f}  {frame.direction:4}  {frame.length:>5}  "
            f"{str(frame.content_type):>5}  {str(frame.req_id):>4}  {frame.name:<38} "
            f"{frame.summary(60)}"
        )
    return "\n".join(lines)


def main(argv: Optional[List[str]] = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Decode MCCourier frames from a capture.")
    parser.add_argument("path", help="proxy_raw.log-style capture, or a .bin frame dump")
    parser.add_argument("--limit", type=int, default=50, help="rows to print")
    parser.add_argument("--pcap", action="store_true", help="treat input as a classic pcap file")
    parser.add_argument("--port", type=int, default=9000, help="TCP port for --pcap")
    args = parser.parse_args(argv)

    if args.pcap:
        frames = list(iter_pcap_frames(args.path, port=args.port))
    else:
        frames = list(iter_log_frames(args.path))

    print(f"# {args.path}: {len(frames)} frames")
    print(_format_table(frames, args.limit))

    key = extract_handshake_key(frames)
    if key:
        print(f"\nhandshake key (msg 120): {len(key)}B {key.hex()}")
    nonce = extract_nonce(frames)
    if nonce is not None:
        print(f"client nonce (msg 104 f102.f1): {nonce}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
