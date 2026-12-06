import zipfile, struct, re, sys
from _paths import SHARKMOD_APK, require

apk = require(SHARKMOD_APK)
z = zipfile.ZipFile(apk)

def uleb128(data, off):
    result = 0; shift = 0
    while True:
        b = data[off]; off += 1
        result |= (b & 0x7f) << shift
        if not (b & 0x80): break
        shift += 7
    return result, off

def dex_strings(data):
    if data[:4] != b'dex\n':
        return []
    string_ids_size, string_ids_off = struct.unpack_from('<II', data, 0x38)
    out = []
    for i in range(string_ids_size):
        (soff,) = struct.unpack_from('<I', data, string_ids_off + i * 4)
        try:
            _, p = uleb128(data, soff)
            end = data.index(b'\x00', p)
            out.append(data[p:end].decode('utf-8', 'replace'))
        except Exception:
            pass
    return out

def elf_strings(data, minlen=5):
    return [m.decode('ascii', 'ignore')
            for m in re.findall(rb'[\x20-\x7e]{%d,}' % minlen, data)]

target = sys.argv[1]
if target.endswith('.dex'):
    ss = dex_strings(z.read(target))
    print(f"=== {target}: {len(ss)} strings ===")
    pat = re.compile(r'shark|bot|agar|ws:|wss|http|socket|port|proxy|target|party|ip|host|'
                     r'overlay|fps|speed|mass|nick|split|eject|server|config|json|pref|'
                     r'inject|hook|native|loadLibrary|dex|WebView|asset|file|path|url',
                     re.I)
    for s in ss:
        if pat.search(s) and len(s) < 200:
            print("  ", s)
else:
    ss = elf_strings(z.read(target))
    print(f"=== {target}: {len(ss)} ascii strings ===")
    pat = re.compile(r'shark|bot|agar|ws://|wss://|websocket|socket|port|proxy|target|party|'
                     r'overlay|fps|mass|nick|split|eject|server|\.json|pref|hook|dex|'
                     r'WebView|asset|file|path|ip|host|miniclip|jni|java',
                     re.I)
    seen = set()
    for s in ss:
        if pat.search(s) and len(s) < 250 and s not in seen:
            seen.add(s)
            print("  ", s)
    print(f"(matched {len(seen)})")