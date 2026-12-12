import hashlib, os
import concurrent.futures as cf
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

ATTACH = r'D:\weinxin\files\xwechat_files\chen-0610_0c56\msg\attach'

def load_templates():
    templates = []
    for root, dirs, files in os.walk(ATTACH):
        for name in files:
            if not name.endswith('.dat'):
                continue
            try:
                with open(os.path.join(root, name), 'rb') as f:
                    data = f.read(64)
            except OSError:
                continue
            if len(data) >= 32 and data[:6] == bytes([0x07,0x08,0x56,0x32,0x08,0x07]):
                templates.append(data[15:31])
                if len(templates) >= 3:
                    return templates
    return templates

TEMPLATES = load_templates()
SIGS = (b'\xff\xd8\xff', b'\x89PN', b'GIF8', b'RIFF', b'BM')

def verify(key_bytes):
    for t in TEMPLATES:
        dec = Cipher(algorithms.AES(key_bytes), modes.ECB()).decryptor()
        out = dec.update(t) + dec.finalize()
        for sig in SIGS:
            if out.startswith(sig):
                return out[:8]
    return None

S0, S1 = 0x0c, 0x56
WXIDS = [b'chen-0610', b'chen-0610_0c56']

def scan(lo):
    step = 1 << 20
    hits = []
    for uin in range(lo, lo + step):
        d = hashlib.md5(str(uin).encode()).digest()
        if d[0] == S0 and d[1] == S1:
            hits.append(uin)
    return lo, hits

def main():
    if not TEMPLATES:
        print('no templates'); return
    ranges = list(range(0, 1<<32, 1 << 20))
    found = []
    done = 0
    with cf.ProcessPoolExecutor() as ex:
        for lo, hits in ex.map(scan, ranges):
            done += 1
            for uin in hits:
                for wxid in WXIDS:
                    keyhex = hashlib.md5(str(uin).encode() + wxid).hexdigest()
                    res = verify(bytes.fromhex(keyhex))
                    if res:
                        found.append((uin, wxid, keyhex[:16], res.hex()))
            if done % 64 == 0:
                print('progress %d/%d chunks, found=%d' % (done, len(ranges), len(found)), flush=True)
    print('FOUND:' if found else 'NOT FOUND hex-string variant', flush=True)
    for u in found[:5]:
        print(' ', u)

if __name__ == '__main__':
    main()
