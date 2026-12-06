# Stage 2 - botManager fields and methods with access flags
# Agario bot-farm research.  See scripts/README.md for the full stage list.

import os, sys, zipfile
from loguru import logger
logger.remove()

from androguard.core.dex import DEX
from _paths import SHARKMOD_APK, require

apk = require(SHARKMOD_APK)
z = zipfile.ZipFile(apk)
d = DEX(z.read('classes13.dex'))

target = 'com/android/support/botManager'
for c in d.get_classes():
    if c.get_name() == target:
        print(f"=== {c.get_name()} ===\n")
        print(f"FIELDS ({len(list(c.get_fields()))}):")
        for f in c.get_fields():
            print(f"  {f.get_access_flags_string():<8} {f.get_descriptor():<22} {f.get_name()}")
        print(f"\nMETHODS ({len(list(c.get_methods()))}):")
        for m in c.get_methods():
            print(f"  {m.get_access_flags_string():<8} {m.get_name()}{m.get_descriptor()}")
        break