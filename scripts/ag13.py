# Stage 13 - instruction-accurate packed-switch location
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
        print("raw code length:", len(code), "bytes\n")

        # locate packed-switch (format 0x0200) by scanning instruction stream
        pos = 0
        found = False
        while pos < len(code) and not found:
            op = code[pos]
            # use androguard to get exact length
            try:
                ins = m.get_code().get_instruction(pos)
                ln = ins.get_length() * 2
            except Exception:
                break
            if op == 0x2b:
                size = struct.unpack_from('<I', code, pos + 2)[0]
                first_key = struct.unpack_from('<i', code, pos + 6)[0]
                targets = struct.unpack_from(f'<{size}i', code, pos + 10)
                print(f"packed-switch @0x{pos:x}: size={size}  first_key={first_key}")
                poff = pos + (size * 2)
                pid, psz = struct.unpack_from('<HH', code, poff)
                print(f"payload @0x{poff:x}: ident=0x{pid:04x} size={psz}\n")
                print("  PACKET ID  ->  branch target")
                for i, t in enumerate(targets):
                    print(f"     {first_key + i:<6} -> 0x{t:x}")
                found = True
            pos += ln
        if not found:
            print("packed-switch not located")
    break