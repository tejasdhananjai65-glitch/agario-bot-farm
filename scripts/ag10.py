# Stage 10 - the compiler-generated lambda$... methods
# Agario bot-farm research.  See scripts/README.md for the full stage list.

import zipfile
from loguru import logger
logger.remove()
from androguard.core.dex import DEX
from _paths import SHARKMOD_APK, require

apk = require(SHARKMOD_APK)
z = zipfile.ZipFile(apk)
d = DEX(z.read('classes13.dex'))

WANT = {
    'lambda$startBots$0$com-android-support-botManager',
    'lambda$startReceiveThread$11$com-android-support-botManager',
    'lambda$startPinger$13$com-android-support-botManager',
    'getResponse',
}

for c in d.get_classes():
    if c.get_name() != 'Lcom/android/support/botManager;':
        continue
    for m in c.get_methods():
        if m.get_name() not in WANT:
            continue
        print(f"\n{'='*74}\n{m.get_name()}{m.get_descriptor()}\n{'='*74}")
        for off, ins in m.get_instructions_idx():
            print(f"  {off:>5}: {ins.get_name():<22} {ins.get_output()}")
    break