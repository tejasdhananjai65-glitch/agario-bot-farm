import re, os
from _paths import SO_STRINGS_DIR

d = SO_STRINGS_DIR
files = ['libMyLibName_arm64-v8a.txt', 'libgdtqjs_arm64-v8a.txt']

pat = re.compile(
    r'^[A-Z][A-Za-z0-9]*(?:[ \-][A-Za-z0-9\+&/\.]{2,})+$'   # multi-word label
)

for fn in files:
    lines = open(os.path.join(d, fn), encoding='utf-8').read().split('\n')
    out, seen = [], set()
    for l in lines:
        l = l.strip()
        if not l or len(l) < 5 or len(l) > 60 or l in seen:
            continue
        if not re.match(r'^[A-Za-z][A-Za-z0-9 _\-\.:/()&+#,%\'\[\]]*$', l):
            continue
        if not (' ' in l):
            continue
        if not re.search(r'[A-Z]{2}', l):
            continue
        if re.search(r'DW_|libunwind|_Z\d|NSt6|failed to construct|processor', l):
            continue
        seen.add(l)
        out.append(l)
    print(f'\n########## {fn} — {len(out)} label-like strings ##########')
    for s in out:
        print('  ', s)