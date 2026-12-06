import zipfile, re, collections
from _paths import SHARKMOD_APK, require

apk = require(SHARKMOD_APK)
z = zipfile.ZipFile(apk)

print("=== ODD TOP-LEVEL ENTRIES (not res/ assets/ META-INF/ lib/) ===")
for n in sorted(z.namelist()):
    if n.split('/')[0] in ("explorestack", "google", "src", "kotlin", "org", "okhttp3"):
        print("  ", n, z.getinfo(n).file_size)

print("\n=== AndroidManifest.xml raw strings ===")
data = z.read('AndroidManifest.xml')
for m in re.findall(rb'[\x20-\x7e]{4,}', data):
    s = m.decode('ascii', 'ignore')
    print("  ", s)

print("\n=== DOMAINS / IPs / URLs across mod artifacts ===")
pat = re.compile(rb'(?:https?://|wss?://)[^\x00\s"\'<>]{4,}|'
                 rb'\b(?:\d{1,3}\.){3}\d{1,3}\b|'
                 rb'\b[a-z0-9][a-z0-9\-\.]*\.(?:me|com|net|org|io|gg|co|xyz|dev|app)\b', re.I)
targets = ['classes13.dex', 'lib/arm64-v8a/libMyLibName.so', 'lib/arm64-v8a/libgdtqjs.so']
for t in targets:
    d = z.read(t)
    hits = sorted(set(m.decode('ascii', 'ignore') for m in pat.findall(d)))
    print(f"\n--- {t} ---")
    for h in hits:
        if len(h) < 5:
            continue
        print("   ", h)