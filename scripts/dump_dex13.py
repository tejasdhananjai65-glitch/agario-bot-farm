import zipfile, struct
from _paths import DEX13_ALL_FILE, OUT_DIR, SHARKMOD_APK, ensure_dir, require

apk = require(SHARKMOD_APK)
z = zipfile.ZipFile(apk)

def uleb128(data, off):
    r = 0; s = 0
    while True:
        b = data[off]; off += 1
        r |= (b & 0x7f) << s
        if not (b & 0x80): break
        s += 7
    return r, off

def dex_strings(data):
    n, off = struct.unpack_from('<II', data, 0x38)
    out = []
    for i in range(n):
        (so,) = struct.unpack_from('<I', data, off + i * 4)
        try:
            _, p = uleb128(data, so)
            out.append(data[p:data.index(b'\x00', p)].decode('utf-8', 'replace'))
        except Exception:
            pass
    return out

ss = dex_strings(z.read('classes13.dex'))
# drop mangled lambda class names, keep the rest
keep = [s for s in ss if '$$ExternalSyntheticLambda' not in s and not s.startswith('lambda$')]
with open(DEX13_ALL_FILE, 'w', encoding='utf-8') as f:
    f.write('\n'.join(keep))
print(f"kept {len(keep)} / {len(ss)}")