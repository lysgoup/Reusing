"""Seed corpus exactly as runner._clean_seed_corpus leaves it: files over
1 MiB dropped, the rest named by their sha1. Copies, never moves the source."""
import hashlib, os, shutil, sys
src, dst = sys.argv[1], sys.argv[2]
os.makedirs(dst, exist_ok=True)
kept = dropped = 0
for root, _, files in os.walk(src):
    for f in files:
        p = os.path.join(root, f)
        if os.path.getsize(p) > 1024 * 1024:
            dropped += 1
            continue
        with open(p, 'rb') as fh:
            h = hashlib.sha1(fh.read()).hexdigest()
        shutil.copyfile(p, os.path.join(dst, h))
        kept += 1
print(f'{src}: {kept} kept, {dropped} dropped (>1MiB), {len(os.listdir(dst))} unique')
