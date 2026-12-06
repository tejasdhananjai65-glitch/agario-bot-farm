import re
from _paths import SO_STRINGS_DIR

p = SO_STRINGS_DIR / "libMyLibName_arm64-v8a.txt"
lines = open(p, encoding='utf-8').read().split('\n')

skip = re.compile(r'^(_Z|NSt6|N12_GLOBAL|DW_|libunwind|libc|\.rel|\.dyn|\.got|\.text|\.rodata|\.data|\.bss|__cxa|__gnu|lib[cg]cxx|_ITM|GLIBC|_edata|_end)')
allowed = re.compile(r"^[A-Za-z0-9 _\-\.:/()\[\]{}#@%+,'\"?!&*;<=>\$^|~]+$")

out, seen = [], set()
for l in lines:
    l = l.strip()
    if not l or skip.match(l) or l in seen or len(l) < 3:
        continue
    if not allowed.match(l):
        continue
    if not re.search(r'[aeiouAEIOU]', l):
        continue
    seen.add(l)
    out.append(l)

print(f'=== READABLE STRINGS ({len(out)}) ===')
for s in out:
    print('  ', s)