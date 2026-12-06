# Stage 12 - packed-switch discovery by raw scan
# Agario bot-farm research.  See scripts/README.md for the full stage list.

import zipfile, struct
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
        code = m.get_code().get_raw()   # androguard 4.x: get_code() returns DalvikCode
        print("code length:", len(code), "bytes")

        switch_at = None
        pos = 0
        for ins in m.get_instructions():
            name = ins.get_name()
            if name.startswith('packed-switch ') or name.startswith('packed-switch-payload'):
                switch_at = pos
                print(f"  0x{pos:x}: {name}  {ins.get_output()}")
            pos += ins.get_length() * 2   # length is in code units

        # locate the packed-switch opcode 0x2b by scanning known offsets
        print("\n--- raw scan for opcode 0x2b (packed-switch) ---")
        for off in range(0, len(code) - 10):
            ident = struct.unpack_from('<H', code, off)[0]
            if ident != 0x0200:
                continue
            size = struct.unpack_from('<I', code, off + 2)[0]
            first_key = struct.unpack_from('<i', code, off + 6)[0]
            targets = struct.unpack_from(f'<{size}i', code, off + 10)
            if not (1000 <= first_key <= 1010) or size < 2:
                continue
            print(f"  packed-switch @0x{off:x}: size={size} first_key={first_key}")
            print(f"  targets: {[hex(t) for t in targets]}")
            poff = off + (size * 2)
            pid, psz = struct.unpack_from('<HH', code, poff)
            print(f"  payload @0x{poff:x} ident=0x{pid:04x} size={psz}")
            print("\n  ==> PACKET ID -> BRANCH TARGET")
            for i, t in enumerate(targets):
                print(f"      id {first_key + i}  ->  0x{t:x}")
    break