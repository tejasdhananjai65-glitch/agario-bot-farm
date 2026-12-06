import zipfile, re, os
from _paths import SHARKMOD_APK, SO_STRINGS_DIR, require

apk = require(SHARKMOD_APK)
z = zipfile.ZipFile(apk)
out = SO_STRINGS_DIR
os.makedirs(out, exist_ok=True)

for n in z.namelist():
    if n.endswith(".so"):
        data = z.read(n)
        ss = [m.decode("ascii", "ignore")
              for m in re.findall(rb'[\x20-\x7e]{4,}', data)]
        base = os.path.basename(n).replace(".so", "") + "_" + n.split("/")[1]
        p = os.path.join(out, base + ".txt")
        with open(p, "w", encoding="utf-8") as f:
            f.write("\n".join(ss))
        print(f"{base}: {len(ss)} strings -> {p}")