import zipfile, re, os, collections
from _paths import SHARKMOD_APK, require

apk = require(SHARKMOD_APK)
z = zipfile.ZipFile(apk)

print("=== META-INF ===")
for n in sorted(z.namelist()):
    if n.startswith("META-INF/"):
        print("  ", n, z.getinfo(n).file_size)

print("\n=== ASSETS/UNPACK: non-media files (config/code) ===")
un = [i for i in z.infolist() if i.filename.startswith("assets/unpack/")]
ext = collections.Counter(os.path.splitext(i.filename)[1].lower() for i in un)
print(dict(ext))
for i in sorted(un, key=lambda x: -x.file_size):
    e = os.path.splitext(i.filename)[1].lower()
    if e not in (".png", ".jpg", ".jpeg", ".mp3", ".ttf", ".otf", ".webp"):
        print(f"   {i.file_size:>10,}  {i.filename}")

print("\n=== SEARCH ALL ASSETS FOR BOT-FARM MARKERS ===")
markers = [b"Bot Farm", b"botCount", b"partyCode", b"serverUrl", b"controlPort",
           b"targetUpdateInterval", b"connectionStagger", b"protocolVersion",
           b"botNames", b"SharkMod", b"sharkmod", b"status_detail", b"party_id",
           b"localhost", b"127.0.0.1", b"0.0.0.0"]
for i in z.infolist():
    if not i.filename.startswith("assets/"):
        continue
    if i.file_size > 6_000_000:
        continue
    try:
        data = z.read(i.filename)
    except Exception:
        continue
    found = [m.decode() for m in markers if m in data]
    if found:
        print(f"   {i.filename}: {found}")

print("\n=== SEARCH DEX FOR MARKERS ===")
dexes = [i.filename for i in z.infolist() if i.filename.endswith(".dex")]
dexes += [i.filename for i in z.infolist() if i.filename.endswith(".dex")]
for n in sorted(set(dexes)):
    data = z.read(n)
    found = [m.decode() for m in markers if m in data]
    if found:
        print(f"   {n}: {found}")

print("\n=== SEARCH NATIVE LIBS FOR MARKERS ===")
for i in z.infolist():
    if not i.filename.endswith(".so"):
        continue
    data = z.read(i.filename)
    found = [m.decode() for m in markers if m in data]
    if found:
        print(f"   {i.filename} ({i.file_size:,}): {found}")

print("\n=== LIST lib/ ===")
for i in z.infolist():
    if i.filename.startswith("lib/"):
        print(f"   {i.file_size:>12,}  {i.filename}")