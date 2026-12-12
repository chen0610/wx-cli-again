# check_tail_consistency.py - proper tail-byte vote across all V2 dat files
import os
from collections import Counter
ATTACH = r'D:\weinxin\files\xwechat_files\chen-0610_0c56\msg\attach'
MAGIC = bytes([0x07,0x08,0x56,0x32,0x08,0x07])
votes = Counter()
count = 0
for root, dirs, files in os.walk(ATTACH):
    for name in files:
        if not name.endswith('.dat'):
            continue
        p = os.path.join(root, name)
        try:
            with open(p, 'rb') as f:
                head = f.read(16)
                f.seek(-1, 2)
                last = f.read(1)[0]
        except OSError:
            continue
        if head[:6] != MAGIC:
            continue
        votes[last] += 1
        count += 1
print('scanned V2 dat files:', count)
for b, c in votes.most_common(10):
    print('  last byte 0x%02x -> implied xor_key 0x%02x : %d (%.1f%%)' % (b, b ^ 0xD9, c, 100.0*c/max(count,1)))
