# Stage 5 - disassemble the protocol-bearing methods of botManager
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
WANT = ['getBackend', 'sendDictionary', 'sendDataWithLength', 'startReceiveThread',
        'handlePacket', 'startBots', 'handleAuthResponse', 'startPinger',
        'handleBotModeChange']

for c in d.get_classes():
    if c.get_name() == TARGET:
        for m in c.get_methods():
            if m.get_name() not in WANT:
                continue
            print(f"\n{'='*70}\n{m.get_name()}{m.get_descriptor()}\n{'='*70}")
            try:
                for off, ins in m.get_instructions_idx():
                    print(f"  {off:>5}: {ins.get_name():<22} {ins.get_output()}")
            except Exception as e:
                print("  <err>", e)
        break