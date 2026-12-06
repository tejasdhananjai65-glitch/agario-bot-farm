# Stage 11 - raw walk of handlePacket looking for the switch payload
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
        print("handlePacket code len:", len(code))

        # walk insns properly
        pos = 0
        while pos < len(code):
            op = code[pos]
            # find packed-switch (0x2b), format 10t
            if op == 0x2b:
                ident = struct.unpack_from('<H', code, pos)[0]
                size = struct.unpack_from('<I', code, pos + 2)[0]
                first_key = struct.unpack_from('<i', code, pos + 6)[0]
                targets = struct.unpack_from(f'<{size}i', code, pos + 10)
                payload_off = (size * 2)   # 10t => payload offset in code units
                payload = pos + payload_off
                pid, psz = struct.unpack_from('<HH', code, payload)
                print(f"\n  packed-switch @0x{pos:x}: ident=0x{ident:04x} size={size} first_key={first_key}")
                print(f"  targets (relative offsets): {[hex(t) for t in targets]}")
                print(f"  payload @0x{payload:x}: ident=0x{pid:04x} size={psz}")
                print(f"  payload targets: {list(struct.unpack_from(f'<{psz}i', code, payload+4))}")
                print("\n  ==> ID -> branch target offset")
                for i, t in enumerate(targets):
                    print(f"      id {first_key + i} -> 0x{t:x}")
                break
            # advance
            sz = 2
            if op == 0x18:      # const-string (2 code units)
                sz = 4
            elif op in (0x14,): sz = 4
            elif op in (0x15, 0x17, 0x1d, 0x1e, 0x1f, 0x20, 0x22, 0x23, 0x24):
                sz = 4
            elif op in (0x16, 0x1a, 0x1c, 0x1f, 0x21, 0x27):
                sz = 4
            elif op in (0x18,):  sz = 4
            elif 0x6e <= op <= 0x72: sz = 4
            elif 0x74 <= op <= 0x78: sz = 6
            elif 0x7b <= op <= 0x8f: sz = 4
            elif 0x90 <= op <= 0xaf: sz = 4
            elif 0xd0 <= op <= 0xe2: sz = 6
            elif op in (0xfa, 0xfb): sz = 6
            elif op == 0x1a: sz = 4
            pos += sz
    break