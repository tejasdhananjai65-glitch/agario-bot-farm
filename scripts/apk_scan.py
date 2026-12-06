import zipfile, os, collections, re
from _paths import SHARKMOD_APK, require

apk = require(SHARKMOD_APK)
z = zipfile.ZipFile(apk)
infos = z.infolist()
print(f"total entries: {len(infos)}")
print(f"apk size: {os.path.getsize(apk):,}")

# top-level dir counts
c = collections.Counter()
for i in infos:
    top = i.filename.split('/')[0]
    c[top] += 1
print("\n=== TOP LEVEL ===")
for k, v in c.most_common(25):
    print(f"  {v:6d}  {k}")

print("\n=== LARGEST 30 ENTRIES ===")
for i in sorted(infos, key=lambda x: -x.file_size)[:30]:
    print(f"  {i.file_size:>12,}  {i.filename}")

print("\n=== .so NATIVE LIBS ===")
libs = [i for i in infos if i.filename.endswith('.so')]
byarch = collections.Counter()
for i in libs:
    parts = i.filename.split('/')
    arch = parts[1] if len(parts) > 1 and parts[1].startswith('lib') else '?'
    byarch[arch] += 1
for k, v in byarch.items():
    print(f"  {k}: {v} libs")

print("\n=== ASSETS (first 60) ===")
assets = [i.filename for i in infos if i.filename.startswith('assets/')]
for a in assets[:60]:
    print("  ", a)
print(f"  ... total assets: {len(assets)}")

print("\n=== KEY FILES PRESENT? ===")
for want in ["AndroidManifest.xml", "classes.dex", "resources.arsc", "META-INF/CERT.RSA", "META-INF/CERT.SF"]:
    print(f"  {want}: {want in z.namelist()}")