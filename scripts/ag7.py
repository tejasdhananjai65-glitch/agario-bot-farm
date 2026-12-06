# Stage 7 - inventory of the desugared lambda classes
# Agario bot-farm research.  See scripts/README.md for the full stage list.

import zipfile
from loguru import logger
logger.remove()
from androguard.core.dex import DEX
from _paths import SHARKMOD_APK, require

apk = require(SHARKMOD_APK)
z = zipfile.ZipFile(apk)
d = DEX(z.read('classes13.dex'))

for c in d.get_classes():
    n = c.get_name()
    if 'botManager$$ExternalSyntheticLambda' not in n:
        continue
    ms = list(c.get_methods())
    sizes = [(m.get_name(), m.get_descriptor()) for m in ms]
    print(f"{n.split('$')[-1]:<28} -> {sizes}")