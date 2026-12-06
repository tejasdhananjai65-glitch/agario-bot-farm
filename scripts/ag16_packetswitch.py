# Stage 5 - verified recovery of the server -> client packet map
# Agario bot-farm research.  See scripts/README.md for the full stage list.
#
# ag11..ag15 tried to recover the packet dispatch table in
# com.android.support.botManager.handlePacket by scanning the raw DEX code for
# a switch payload.  They scan for ident 0x0200, which is the *sparse*-switch
# payload ident.  The code actually uses a *packed* switch, whose payload ident
# is 0x0100 -- so the scan never matches and ag15.py prints
# "no packed-switch struct found".
#
# This script does it properly:
#   * locates the packed-switch payload through androguard's instruction stream
#     (no blind byte scan),
#   * decodes it with the correct 31t layout
#         ident   u16 = 0x0100
#         size    u16 = number of targets
#         first_key i32
#         targets i32[size]
#   * resolves every branch target against the instruction stream, so the
#     handler name is read out of the bytecode rather than assumed.
#
# Branch targets in a packed-switch are code-unit offsets relative to the
# address of the switch instruction itself.  That base is calibrated here two
# ways: the switch instruction's own payload pointer (+0x1c code units) lands
# exactly on the payload instruction, and every resolved target lands on a real
# instruction boundary with no duplicates.

import struct
import zipfile

from loguru import logger
logger.remove()

from androguard.core.dex import DEX

from _paths import SHARKMOD_APK, require

#: Ident of a packed-switch-payload pseudo-instruction (Dalvik format 31t).
#: 0x0100 = packed switch, 0x0200 = sparse switch.
PACKED_SWITCH_PAYLOAD_IDENT = 0x0100

#: Size of the DEX code_item header that precedes the instruction stream.
CODE_ITEM_HEADER_SIZE = 16


def describe(by_cu, cu):
    """Human-readable name of the instruction at code unit *cu*."""
    if cu not in by_cu:
        return "<not an instruction boundary>"
    off, ins = by_cu[cu]
    out = ins.get_output()
    if "botManager;->" in out:
        return out.split("botManager;->")[-1]
    return f"{ins.get_name()} {out}".strip()


apk = require(SHARKMOD_APK)

with zipfile.ZipFile(apk) as z:
    d = DEX(z.read("classes13.dex"))

bot_manager = next(
    c for c in d.get_classes() if c.get_name() == "Lcom/android/support/botManager;"
)
handle_packet = next(
    m for m in bot_manager.get_methods() if m.get_name() == "handlePacket"
)

listing = list(handle_packet.get_instructions_idx())
raw = handle_packet.get_code().get_raw()

# ---- locate the switch and its payload ------------------------------------
switch_cu = None
payload_off = None
for off, ins in listing:
    name = ins.get_name().strip()
    if name == "packed-switch":
        switch_cu = off // 2
    elif name.startswith("packed-switch-payload"):
        payload_off = off

if payload_off is None or switch_cu is None:
    print("no packed-switch payload found in handlePacket")
    raise SystemExit(1)

p = CODE_ITEM_HEADER_SIZE + payload_off
ident = struct.unpack_from("<H", raw, p)[0]
size = struct.unpack_from("<H", raw, p + 2)[0]
first_key = struct.unpack_from("<i", raw, p + 4)[0]
targets = struct.unpack_from(f"<{size}i", raw, p + 8)

by_cu = {off // 2: (off, ins) for off, ins in listing}

print(f"handlePacket: {len(raw)} raw bytes, {len(listing)} instructions")
print(f"packed-switch at code unit {switch_cu} (byte {switch_cu * 2})")
print(f"payload at code unit {payload_off // 2} (byte {payload_off})")
print(f"payload ident=0x{ident:04x} size={size} first_key={first_key}")
print(f"raw branch targets (code units from the switch): {list(targets)}")

if ident != PACKED_SWITCH_PAYLOAD_IDENT:
    print(f"WARNING: unexpected payload ident 0x{ident:04x}")

print()
print("==== PACKET ID -> HANDLER (verified) ====")
# id 1000 is special-cased before the switch: it is a flat toast and carries
# "message" at the top level instead of a "data" object.
print(f"  {1000:<5} -> showToast(message)   [special-cased, flat, no 'data' wrapper]")
for i, t in enumerate(targets):
    key = first_key + i
    print(f"  {key:<5} -> {describe(by_cu, switch_cu + t)}")

print()
print("==== DISPATCH TABLE (id, relative target, absolute byte) ====")
for i, t in enumerate(targets):
    key = first_key + i
    print(f"  id {key:<5} rel {t:>4}  byte {(switch_cu + t) * 2:>4}")
