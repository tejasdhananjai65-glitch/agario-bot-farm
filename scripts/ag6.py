# Stage 6 - disassemble the synthetic lambda bodies (thread entry points)
# Agario bot-farm research.  See scripts/README.md for the full stage list.

import zipfile
from loguru import logger
logger.remove()
from androguard.core.dex import DEX
from _paths import SHARKMOD_APK, require

apk = require(SHARKMOD_APK)
z = zipfile.ZipFile(apk)
d = DEX(z.read('classes13.dex'))

# the real logic lives in botManager$$ExternalSyntheticLambda0 (startBots)
# and the read/ping loops
WANT = {
    'Lcom/android/support/botManager$$ExternalSyntheticLambda0;',  # startBots body
    'Lcom/android/support/botManager$$ExternalSyntheticLambda11;', # startReceiveThread
    'Lcom/android/support/botManager$$ExternalSyntheticLambda13;', # startPinger
}

for c in d.get_classes():
    if c.get_name() in WANT:
        print(f"\n{'#'*72}\n# {c.get_name()}\n{'#'*72}")
        for m in c.get_methods():
            if m.get_name() != 'run':
                continue
            try:
                for off, ins in m.get_instructions_idx():
                    print(f"  {off:>5}: {ins.get_name():<22} {ins.get_output()}")
            except Exception as e:
                print("  <err>", e)