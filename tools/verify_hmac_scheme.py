# verify_hmac_scheme.py - replicate wx-cli's verify_hmac_page1 in Python to confirm the scheme
import hashlib, hmac

DB = r'D:\weinxin\files\xwechat_files\chen-0610_0c56\db_storage\contact\contact.db'
KEY = bytes.fromhex('49b25fbf3417e36a92cd51d416fa13c641ab8b92a9a4027ce4df90d535b72df4')
data = open(DB, 'rb').read(4096)

# wx-cli's scheme:
# mac_salt = salt XOR 0x3a
# mac_key = pbkdf2_hmac_sha512(enc_key, mac_salt, 2 iterations, 32 bytes)
# HMAC-SHA512(mac_key, content + iv + page_no_le) == stored_hmac

salt = data[:16]
mac_salt = bytes(b ^ 0x3a for b in salt)
mac_key = hashlib.pbkdf2_hmac('sha512', KEY, mac_salt, 2, 32)
print('mac_key:', mac_key.hex())

content = data[16:4096-80]
iv = data[4096-80:4096-80+16]
stored = data[4096-80+16:4096-80+16+64]
print('stored hmac:', stored.hex())

mac_data = content + iv + (1).to_bytes(4, 'little')
h = hmac.new(mac_key, mac_data, hashlib.sha512).digest()
print('computed hmac:', h.hex())
print('MATCH:', h == stored)
