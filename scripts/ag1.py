# Stage 1 - extract the bot DEX and dump the botManager class members
# Agario bot-farm research.  See scripts/README.md for the full stage list.

import zipfile, os, sys
from androguard.core.dex import DEX
from _paths import DEX_OUT_DIR, SHARKMOD_APK, require

apk = require(SHARKMOD_APK)
out = DEX_OUT_DIR
os.makedirs(out, exist_ok=True)

z = zipfile.ZipFile(apk)
data = z.read('classes13.dex')
open(os.path.join(out, 'classes13.dex'), 'wb').write(data)
print(f"extracted classes13.dex: {len(data):,} bytes", flush=True)

d = DEX(data)
print(f"classes: {len(list(d.get_classes()))}", flush=True)

target = 'com/android/support/botManager'
for c in d.get_classes():
    if c.get_name() == target:
        print(f"\n=== {c.get_name()} ===", flush=True)
        fields = [f.get_name() for f in c.get_fields()]
        print(f"\nFIELDS ({len(fields)}):", flush=True)
        print("  " + ", ".join(fields), flush=True)
        print(f"\nMETHODS:", flush=True)
        for m in c.get_methods():
            print(f"  {m.get_name()}{m.get_descriptor()}", flush=True)
        break