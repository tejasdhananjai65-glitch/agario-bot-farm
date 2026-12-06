#!/usr/bin/env python3
"""Ground-truth test: does the static 16-byte login key really decrypt the
captured ``mt=120`` handshake blob?

This is the check that closed the credential investigation::

    key   = the 16-byte static login key recovered from the client
    mt120 = base64( IV(16) || AES-CBC-ciphertext )
    pt    = AES-CBC-decrypt(key, IV, ct)   -> a small protobuf whose field 1
                                               selects the login shape
                                               (v6 / v4 / v1)

Why it is decisive
------------------
PKCS#5 padding validity lives in the *last* ciphertext block, so it is
completely independent of the IV.  One AES decryption per candidate key
therefore tests that key against every possible IV at once, and a hit on two
independent captured ciphertexts is a ~1-in-65,536 coincidence.  See
``docs/credentials.md`` §5.

The key is **not** in this repository
-------------------------------------
It is live credential material.  It is read at run time from exactly one of

  * the ``AGARIO_LOGIN_KEY`` environment variable (the 16 ASCII bytes), or
  * ``samples/login_key.txt`` -- inside the git-ignored ``samples/`` directory,

and from nowhere else.  It is deliberately *not* accepted as a command-line
argument, because a process argument is visible to every other process on the
machine.  When neither source is set the script stops with an actionable
message instead of running a check that cannot succeed.

Where the key comes from
------------------------
It is the client's environment-configuration property that the engine looks up
under the name ``protoEncryptionSecret``: a **static 16-byte constant**
compiled into the client build -- not a per-session value, and not a PBKDF2
output.  It can be re-derived from the client build, or read out of the
public reference implementation (``Princeagar22/p``).  ``docs/credentials.md``
§8 has the full account; ``docs/reference-repo-analysis.md`` §2 has the
reference implementation's side of it.

Inputs
------
Packet captures are **not** committed to this repository.  Put them in
``captures/``, or point ``AGARIO_CAPTURES_DIR`` at the directory that holds
them.  The names looked for are the ones this check was written against::

    newguest_login.pcap
    new_guest_live.pcap
    fresh_login_now.pcap
"""

from __future__ import annotations

import base64
import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
# ``scripts/protocol`` for the codec, ``scripts`` for the path anchors.
sys.path.insert(0, str(HERE.parent / "protocol"))
sys.path.insert(0, str(HERE.parent))

from _paths import CAPTURES_DIR, LOGIN_KEY_FILE  # noqa: E402
from mccourier import iter_pcap_frames  # noqa: E402

#: Capture file names this check was written against (relative to CAPTURES_DIR).
CAPTURE_NAMES = [
    "newguest_login.pcap",
    "new_guest_live.pcap",
    "fresh_login_now.pcap",
]

#: login shape id -> family, as recovered from the handshake plaintext.
SHAPE_BY_F1 = {3: "v6", 2: "v6", 5: "v6", 4: "v4", 1: "v1"}


def load_key() -> bytes:
    """Return the 16-byte login key from the environment or the local file.

    Exits with an actionable message when neither source supplies one.
    """
    raw = os.environ.get("AGARIO_LOGIN_KEY")
    source = "AGARIO_LOGIN_KEY"
    if not raw:
        if LOGIN_KEY_FILE.is_file():
            raw = LOGIN_KEY_FILE.read_text(encoding="utf-8", errors="replace")
            source = str(LOGIN_KEY_FILE)
    if not raw:
        raise SystemExit(
            "no login key supplied.\n"
            "\n"
            "The 16-byte static login key is live credential material and is\n"
            "deliberately not committed to this repository.  Supply it in one\n"
            "of two ways:\n"
            "\n"
            "  * set the AGARIO_LOGIN_KEY environment variable, or\n"
            "  * put the 16 ASCII bytes in:\n"
            "        {path}\n"
            "\n"
            "Where the key comes from is documented in docs/credentials.md §8.\n".format(
                path=LOGIN_KEY_FILE
            )
        )
    key = raw.strip().encode("ascii", "strict")
    if len(key) != 16:
        raise SystemExit(
            "the login key must be exactly 16 bytes; got {n} from {src}.\n".format(
                n=len(key), src=source
            )
        )
    return key


def b64d(text: str) -> bytes:
    """Base64-decode, tolerating a missing padding run."""
    return base64.b64decode(text + "=" * (-len(text) % 4))


def wire_fields(buf: bytes):
    """Minimal protobuf field walker -> {field_no: [values]}."""
    out = {}
    i = 0

    def varint():
        nonlocal i
        value = 0
        shift = 0
        while True:
            byte = buf[i]
            i += 1
            value |= (byte & 0x7F) << shift
            if not byte & 0x80:
                return value
            shift += 7

    while i < len(buf):
        try:
            key = varint()
        except IndexError:
            break
        field, wire = key >> 3, key & 7
        if wire == 0:
            try:
                out.setdefault(field, []).append(varint())
            except IndexError:
                break
        elif wire == 2:
            try:
                length = varint()
            except IndexError:
                break
            if i + length > len(buf):
                break
            out.setdefault(field, []).append(buf[i:i + length])
            i += length
        elif wire == 5:
            i += 4
        elif wire == 1:
            i += 8
        else:
            break
    return out


def main() -> int:
    try:
        from Crypto.Cipher import AES
    except ImportError:
        raise SystemExit(
            "pycryptodome is required for this check:\n"
            "\n"
            "    python -m pip install pycryptodome\n"
        )

    key = load_key()
    print("login key: 16 bytes, from %s (not printed)" % (
        "AGARIO_LOGIN_KEY" if os.environ.get("AGARIO_LOGIN_KEY") else str(LOGIN_KEY_FILE)
    ))
    print("captures:   %s" % CAPTURES_DIR)

    for name in CAPTURE_NAMES:
        cap = Path(CAPTURES_DIR) / name
        if not cap.is_file():
            print("=" * 70)
            print("CAPTURE: %s" % name)
            print("  skip (missing)")
            continue
        print("=" * 70)
        print("CAPTURE: %s" % name)
        found = 0
        for frame in iter_pcap_frames(str(cap), port=9000):
            if frame.req_id != 120:
                continue
            blob = None
            for value in (frame.req_fields or {}).get(112, []):
                if isinstance(value, (bytes, bytearray)):
                    blob = bytes(value)
                elif isinstance(value, str):
                    blob = value.encode()
            if not blob:
                continue
            found += 1
            try:
                raw = b64d(blob.decode("ascii", "replace"))
            except Exception:
                continue
            if len(raw) < 32:
                continue
            iv, ciphertext = raw[:16], raw[16:]
            plaintext = AES.new(key, AES.MODE_CBC, iv).decrypt(ciphertext)
            pad = plaintext[-1]
            valid = 1 <= pad <= 16 and plaintext.endswith(bytes([pad]) * pad)
            unpadded = plaintext[:-pad] if valid else plaintext
            fields = wire_fields(unpadded)
            f1 = fields.get(1, [None])[0]
            printable = "".join(chr(c) if 32 <= c < 127 else "." for c in unpadded[:48])
            print("  mt=120  |blob|=%d  PKCS5=%s  f1=%s" % (len(raw), valid, f1))
            print("        plaintext hex : %s" % unpadded[:32].hex())
            print("        printable     : %s" % printable)
            if f1 is not None:
                shape = SHAPE_BY_F1.get(f1, "?")
                print("        -> login shape : %s  (outer field %d)" % (shape, f1))
        if not found:
            print("  no mt=120 frames found in this capture")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
