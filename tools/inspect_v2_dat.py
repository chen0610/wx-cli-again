import os
ATTACH = r'D:\weinxin\files\xwechat_files\chen-0610_0c56\msg\attach'

def xor(data, k):
    return bytes(b ^ k for b in data)

# 1) a real .dat (V2 header) and its known plaintext expectation
dat_path = None
for root, dirs, files in os.walk(ATTACH):
    for name in files:
        if not name.endswith('.dat'):
            continue
        p = os.path.join(root, name)
        with open(p, 'rb') as f:
            head = f.read(64)
        if len(head) >= 16 and head[:6] == bytes([0x07,0x08,0x56,0x32,0x08,0x07]):
            dat_path = p
            break
    if dat_path:
        break
print('dat:', dat_path)
data = open(dat_path, 'rb').read()
print('size:', len(data))
print('head:', data[:48].hex())
last = data[-1]
print('last byte: 0x%02x' % last)

KNOWN = {
    'chen-0610_0c56': '8645bcbf72b9ef1b',
    'chen-0610': '5ef8a4255f56dfac',
}

for wxid, keyhex in KNOWN.items():
    key = bytes.fromhex(keyhex)
    for k in range(256):
        dec = xor(data[:32], k)
        if dec == key * 2:
            print('MATCH %s xor=0x%02x -> first 32 bytes decode to key repeated' % (wxid, k))
    print('%s: no plain repeat match; xor-decoded head with candidate keys:' % wxid)
    for k in (0x5f, 0x04, last ^ 0xD9):
        print('  xor 0x%02x head: %s' % (k, xor(data[:32], k).hex()))
