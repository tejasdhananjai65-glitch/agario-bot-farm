# Stage 14 - packet-id to branch-target map with handler names
# Agario bot-farm research.  See scripts/README.md for the full stage list.

import zipfile, struct
# NOTE: the ident this script scans for (0x0200) is the *sparse*-switch
# ident; the code actually uses a *packed* switch (0x0100).
# See ag16_packetswitch.py for the corrected decoder.

from loguru import logger
logger.remove()
from androguard.core.dex import DEX
from _paths import SHARKMOD_APK, require

apk = require(SHARKMOD_APK)
z = zipfile.ZipFile(apk)
d = DEX(z.read('classes13.dex'))

for c in d.get_classes():
    if c.get_name() != 'Lcom/android/support/botManager;':
        continue
    for m in c.get_methods():
        if m.get_name() != 'handlePacket':
            continue
        code = m.get_code().get_raw()

        # walk with real instruction lengths, recording byte offsets
        offs = {off: ins for off, ins in m.get_instructions_idx()}
        print("byte offsets of instructions:", sorted(offs)[:12], "...\n")

        sw_off = None
        for off, ins in offs.items():
            if ins.get_name().strip() == 'packed-switch':
                sw_off = off
        print("packed-switch at byte offset:", hex(sw_off) if sw_off else None)

        size = struct.unpack_from('<I', code, sw_off + 2)[0]
        first_key = struct.unpack_from('<i', code, sw_off + 6)[0]
        targets = struct.unpack_from(f'<{size}i', code, sw_off + 10)
        print(f"size={size}  first_key={first_key}")
        print(f"targets={[hex(t) for t in targets]}")

        poff = sw_off + size * 2      # 10t payload offset in code units
        pid, psz = struct.unpack_from('<HH', code, poff)
        print(f"payload @0x{poff:x} ident=0x{pid:04x} size={psz}")

        HANDLERS = {
            0x64: 'handleKeyChange',
            0x72: 'handleBotModeChange',
            0x80: 'handlePong',
            0x88: 'handleAuthResponse',
            0x96: 'handleError("Unkown Packet Received")',
        }
        print("\n==== SERVER -> CLIENT PACKET MAP ====")
        print(f"  1000  -> showToast(message)   [special-cased, flat, no data]")
        for i, t in enumerate(targets):
            print(f"  {first_key + i:<5} -> {HANDLERS.get(t, hex(t))}")
    break