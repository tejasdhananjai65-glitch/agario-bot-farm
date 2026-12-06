# Stage 15 - final packet-map printer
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
        print("raw len:", len(code))

        # locate packed-switch struct: ident 0x0200, size 2..8, first_key ~1001
        hit = None
        for off in range(0, len(code) - 12, 2):
            ident, size, first_key = struct.unpack_from('<HIi', code, off)
            if ident == 0x0200 and 2 <= size <= 8 and 990 <= first_key <= 1020:
                targets = struct.unpack_from(f'<{size}i', code, off + 10)
                if all(-4096 < t < 4096 for t in targets):
                    hit = (off, size, first_key, targets)
                    break

        if not hit:
            print("no packed-switch struct found")
        else:
            off, size, first_key, targets = hit
            print(f"\nfound @0x{off:x}: size={size} first_key={first_key}")
            poff = off + size * 2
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
            print("  1000  -> showToast(message)          [flat, no 'data' wrapper]")
            for i, t in enumerate(targets):
                print(f"  {first_key + i:<6} -> {HANDLERS.get(t, hex(t))}")
    break