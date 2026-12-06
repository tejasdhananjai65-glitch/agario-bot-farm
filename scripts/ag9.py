# Stage 9 - targeted lambda bodies, resolved to their parent method
# Agario bot-farm research.  See scripts/README.md for the full stage list.

import zipfile
from loguru import logger
logger.remove()
from androguard.core.dex import DEX
from _paths import SHARKMOD_APK, require

apk = require(SHARKMOD_APK)
z = zipfile.ZipFile(apk)
d = DEX(z.read('classes13.dex'))

TARGETS = {
    'Lcom/android/support/botManager$$ExternalSyntheticLambda22;': 'startBots BODY',
    'Lcom/android/support/botManager$$ExternalSyntheticLambda21;': 'startReceiveThread BODY',
    'Lcom/android/support/botManager$$ExternalSyntheticLambda17;': 'startPinger BODY',
}

for c in d.get_classes():
    if c.get_name() not in TARGETS:
        continue
    print(f"\n{'#'*72}\n# {TARGETS[c.get_name()]}  ->  {c.get_name()}\n{'#'*72}")
    for m in c.get_methods():
        if m.get_name() != 'run':
            continue
        for off, ins in m.get_instructions_idx():
            print(f"  {off:>5}: {ins.get_name():<22} {ins.get_output()}")