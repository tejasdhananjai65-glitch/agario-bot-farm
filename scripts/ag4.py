# Stage 4 - botManager field initial values and full method list
# Agario bot-farm research.  See scripts/README.md for the full stage list.

import zipfile
from loguru import logger
logger.remove()
from androguard.core.dex import DEX
from _paths import SHARKMOD_APK, require

apk = require(SHARKMOD_APK)
z = zipfile.ZipFile(apk)
d = DEX(z.read('classes13.dex'))

TARGET = 'Lcom/android/support/botManager;'
for c in d.get_classes():
    if c.get_name() == TARGET:
        print("=== botManager FIELDS ===")
        for f in c.get_fields():
            init = f.get_init_value()
            iv = ''
            try:
                v = init.get_value()
                if v is not None:
                    iv = f" = {v!r}"
            except Exception:
                pass
            print(f"  {f.get_access_flags_string():<9} {f.get_descriptor():<26} {f.get_name()}{iv}")
        print("\n=== botManager METHODS ===")
        for m in c.get_methods():
            print(f"  {m.get_access_flags_string():<9} {m.get_name()}{m.get_descriptor()}")
        break