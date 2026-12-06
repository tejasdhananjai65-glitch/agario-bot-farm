import zipfile, re, struct
from _paths import SHARKMOD_APK, require

apk = require(SHARKMOD_APK)
z = zipfile.ZipFile(apk)

data = z.read('AndroidManifest.xml')

# AXML string pool: header at 0x08 -> ResStringPool_header
# chunk type 0x0001, then headerSize, chunkSize, stringCount, styleCount, flags, stringsStart, stylesStart
# then offsets, then string data (UTF-16 if flag 0x100)
try:
    pos = 0x08
    ctype, hsize, csize = struct.unpack_from('<HHI', data, pos)
    scount, stcount, flags, sstart, sststart = struct.unpack_from('<IIIII', data, pos + 8)
    print(f"string pool: type=0x{ctype:04x} count={scount} flags=0x{flags:x} utf8={bool(flags & 0x100)}")
    offsets = []
    base = pos + 28
    for i in range(scount):
        offsets.append(struct.unpack_from('<I', data, base + i * 4)[0])
    datastart = pos + sstart
    out = []
    for o in offsets:
        p = datastart + o
        if flags & 0x100:
            # utf8: skip utf16 len(1-2 bytes) then utf8 len(1-2 bytes)
            a = data[p]; p += 1
            if a & 0x80: p += 1
            b = data[p]; p += 1
            if b & 0x80: p += ((b & 0x7f) << 8) | data[p]; p += 1
            end = data.index(b'\x00', p)
            s = data[p:end].decode('utf-8', 'replace')
        else:
            ln = struct.unpack_from('<H', data, p)[0]
            if ln & 0x8000:
                ln = ((ln & 0x7fff) << 16) | struct.unpack_from('<H', data, p + 2)[0]
                p += 4
            else:
                p += 2
            s = data[p:p + ln * 2].decode('utf-16-le', 'replace')
        out.append(s)
    print(f"decoded {len(out)} manifest strings\n")
    for s in out:
        if s.strip():
            print("  ", s)
except Exception as e:
    print("AXML parse failed:", e)
    # fallback: utf-16le sweep
    print("\n--- UTF-16LE sweep ---")
    for m in re.findall(rb'(?:[\x20-\x7e]\x00){4,}', data):
        print("  ", m.decode('utf-16-le', 'ignore'))