# Stage 8 - targeted lambda bodies (bot/control/ping threads)
# Agario bot-farm research.  See scripts/README.md for the full stage list.

import zipfile
from loguru import logger
logger.remove()
from androguard.core.dex import DEX
from _paths import SHARKMOD_APK, require

apk = require(SHARKMOD_APK)
z = zipfile.ZipFile(apk)
d = DEX(z.read('classes13.dex'))

WANT = ['ExternalSyntheticLambda22', 'ExternalSyntheticLambda21', 'ExternalSyntheticLambda17']
for c in d.get_classes():
    n = c.get_name()
    if 'botManager$$ExternalSyntheticLambda' not in n:
        continue
    if n.split('$')[-1] not in WANT:
        continue
    print(f"\n{'#'*72}\n# {n.split('$')[-1]}   ({'startBots' if '22' in WANT and n.endswith('22;') else ''}"
          f"{'startReceiveThread' if n.endswith('21;') else ''}"
          f"{'startPinger' if n.endswith('17;') else ''})\n{'#'*72}")
    for m in c.get_methods():
        if m.get_name() != 'run':
            continue
        for off, ins in m.get_instructions_idx():
            print(f"  {off:>5}: {ins.get_name():<22} {ins.get_output()}")