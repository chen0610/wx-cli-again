# xor_semantics.py - determine what the V2 xor byte actually is, using the verified key
import hashlib, os
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

ATTACH = r'D:\weinxin\files\xwechat_files\chen-0610_0c56\msg\attach'
KEY = b'a0c52c4e10bc6d8a'  # md5('220135775' + 'chen-0610')[:16] hex-string, verified earlier

def aes_ecb_dec(data):
    d = Cipher(algorithms.AES(KEY), modes.ECB()).decryptor()
    return d.update(data) + d.finalize()

SIGS = (b'\xff\xd8\xff', b'\x89PN', b'GIF8', b'RIFF', b'BM')

checked = 0
lastbytes = {}
for root, dirs, files in os.walk(ATTACH):
    for name in files:
        if not name.endswith('.dat'):
            continue
        p = os.path.join(root, name)
        try:
            with open(p, 'rb') as f:
                data = f.read()
        except OSError:
            continue
        if len(data) < 64 or data[:6] != bytes([0x07,0x08,0x56,0x32,0x08,0x07]):
            continue
        # template block at offset 15..31 (header is 15 bytes: 6 magic + 9 len/other?)
        # verified template: data[15:31] decrypts to image signature
        t = data[15:31]
        dec = aes_ecb_dec(t)
        if dec[:3] in SIGS or dec[:4] in (b'GIF8', b'RIFF', b'BM  ') or dec[:2] == b'BM':
            checked += 1
            last = data[-1]
            lastbytes[last] = lastbytes.get(last, 0) + 1
            if checked <= 5:
                print('file', name, 'size', len(data), 'last byte 0x%02x' % last)
                print('  head:', data[:32].hex())
                print('  tail:', data[-16:].hex())
                print('  dec(template):', dec[:16].hex(), dec[:4])
        if checked >= 50:
            break
    if checked >= 50:
        break

print('checked', checked, 'files; last-byte distribution:')
for b, c in sorted(lastbytes.items(), key=lambda kv: -kv[1]):
    print('  0x%02x -> %d' % (b, c))
