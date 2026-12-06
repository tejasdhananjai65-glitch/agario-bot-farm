# Stage 3 - full class inventory of classes13.dex, then botManager in detail
# Agario bot-farm research.  See scripts/README.md for the full stage list.

import zipfile
from loguru import logger
logger.remove()
from androguard.core.dex import DEX
from _paths import SHARKMOD_APK, require

apk = require(SHARKMOD_APK)
z = zipfile.ZipFile(apk)
d = DEX(z.read('classes13.dex'))

names = [c.get_name() for c in d.get_classes()]
print(f"total classes: {len(names)}")
for n in sorted(names):
    print("  ", n)

print("\n\n########## BOTMANAGER DETAIL ##########")
for c in d.get_classes():
    if 'botManager' in c.get_name():
        print(f"\n=== {c.get_name()} ===")
        print("\nFIELDS:")
        for f in c.get_fields():
            print(f"  {f.get_access_flags_string():<9} {f.get_descriptor():<24} {f.get_name()}")
        print("\nMETHODS:")
        for m in c.get_methods():
            print(f"  {m.get_access_flags_string():<9} {m.get_name()}{m.get_descriptor()}")