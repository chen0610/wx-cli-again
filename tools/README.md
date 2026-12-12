# 逆向分析脚本

Windows WeChat 4.2.1.11 逆向过程中沉淀的可复用验证脚本。逆向结论见 `docs/windows-4.2-decryption.md`。

## Python 脚本

| 脚本 | 用途 |
|------|------|
| `verify_hmac_scheme.py` | 验证 SQLCipher 4 页 HMAC 方案：`mac_key = pbkdf2_sha512(key, salt^0x3a, 2)`，HMAC 输入 = content + iv + pgno(LE)。与 wx-cli `src/crypto/mod.rs` 的 `verify_hmac_page1` 一致 |
| `xor_semantics.py` | 分析 V2 `.dat` 尾部 XOR 段语义：尾字节 = 图片真实结尾 XOR xor_key（JPEG `ff d9`、PNG IEND CRC `82`） |
| `check_tail_consistency.py` | 全量统计 `.dat` 尾字节投票分布，验证双众数投票算法（JPEG/PNG 两票都指向 `uin & 0xff`） |
| `verify_disk_derive.py` | 验证图片 AES key 磁盘派生算法：枚举 2^32 uin，`md5(str(uin))[:2] == wxid 后缀` 过滤 + AES 模板反验 |
| `inspect_v2_dat.py` | 检查 V2 `.dat` 文件结构（magic / aes_size / xor_size / 模板块） |

## Frida 脚本（`frida/`）

| 脚本 | 用途 |
|------|------|
| `hook_db_key.js` | 扫描进程内存中 DB raw key 字节（结论：raw key 不常驻内存） |
| `hook_full_xhex.js` | 扫描完整 99 字节 `x'<64hex_key><32hex_salt>'` 模式（明文 + WCDB XOR 混淆两种形态） |
| `verify_xor_hit.js` | 读取并解码 XOR 混淆命中，确认与 all_keys.json 一致 |

运行方式（以 verify_xor_hit.js 为例）：

```powershell
frida -p <Weixin主进程PID> -l tools/frida/verify_xor_hit.js
```

Python 脚本大多硬编码了本机数据路径（`D:weinxiniles...`），复用到其他机器前先改路径常量。
