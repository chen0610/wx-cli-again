# Windows WeChat 4.2.1.11 数据库解密分析报告

## 执行摘要

**结论：wx-cli 的 Windows 扫描器已改进（多进程 + salt 邻接模式），但在 4.2.1.11 上仍无法自动提取密钥。key 不以明文格式驻留内存，SQLCipher 完全内部实现 KDF/AES，需要深度 hook 或手动提取。**

实测验证：
- 改进后的扫描器找到 299 个候选密钥，但 0/20 个数据库匹配成功
- 暴力测试 1350 个内存候选密钥（salt 附近所有 32 字节窗口），全部失败
- Frida hook bcrypt.dll 的 PBKDF2/哈希函数：spawn + 登录场景下 0 次调用
- 明文 SQLite 页在内存中找到 102 个（SQLCipher 页缓存），但 key 仍非明文

## 环境信息

| 项目 | 值 |
|------|-----|
| 微信版本 | 4.2.1.11 |
| 进程名 | Weixin.exe（5 个进程：300, 21756, 21256, 24792, 9720） |
| 安装路径 | D:\Program Files\Tencent\Weixin\4.2.1.11\ |
| 数据库路径 | D:\weinxin\files\xwechat_files\<account>\db_storage\ |
| 当前活跃账号 | chen-0610_0c56（contact.db 8.8MB） |
| 空闲账号 | wxid_3rl33hyaj09x22_afb6（contact.db 155KB） |

## 加密参数（已验证）

| 参数 | 值 | 验证方式 |
|------|-----|----------|
| 加密算法 | SQLCipher 4.x (AES-256-CBC) | 内存中发现 cipher_compatibility, cipher_default_kdf_iter, cipher_default_page_size 等 SQLCipher 4 特征字符串 |
| 页大小 | 4096 字节 | WAL header 明文读取验证（magic 0x377f0682）；明文页头 reserved=0x50=80 字节 |
| Salt | 每个 DB 前 16 字节 | 文件头直接读取（如 chen-0610: c9930b2402c1bf138af585289b8eebd5） |
| Key 长度 | 32 字节 | SQLCipher 标准 |
| KDF | PBKDF2-SHA512 | SQLCipher 4 默认（推测，未从内存直接确认） |
| KDF 迭代次数 | 256000（推测） | SQLCipher 4 默认 |
| HMAC | SHA512 | SQLCipher 4 默认（推测） |
| Reserved 区 | 80 字节 (IV16 + HMAC64) | 明文页头 offset 20 = 0x50 |

## 已做的代码改动（未提交）

本轮逆向过程中改进了 Windows 扫描器（src/scanner/mod.rs + src/scanner/windows.rs，+88/-34 行）：

1. **多进程扫描**：find_wechat_pid() → find_wechat_pids()，扫描所有 Weixin.exe 进程（微信有 5 个进程，主进程 PID 300 持有密钥）
2. **新增 is_readable_page()**：识别 PAGE_READONLY / PAGE_EXECUTE_READ 页面（之前只扫可写页）
3. **新增 salt 邻接 key 搜索**：collect_salt_adjacent_keys() 在已知 DB salt 前后搜索 32 字节 key（BEFORE: 32/40/48 偏移，AFTER: 0/8/16 偏移）
4. **宽匹配扫描条件**：可写页全扫 + 只读大映射（≤64MB）扫描

cargo check 通过（1 个 dead_code warning）。**尚未 commit**（等用户确认）。

## 关键发现（运行时证据）

### 1. salt 在内存中存在，但 key 不在附近
- chen-0610 的 contact.db salt c9930b2402c1bf138af585289b8eebd5 在主进程 PID 300 内存中找到 6 次（其他 4 个进程 0 次）
- 这些 salt 出现在 SQLite 页缓存/BLOB 结构中，前后都是指针和元数据
- 暴力提取 salt 附近所有 32 字节窗口得到 1350 个候选，用 wx-cli 的 SQLCipher 验证全部失败

### 2. Key 不以明文格式存储
- 没有 x'<96hex>' 格式字符串（WCDB 旧版缓存模式失效）
- 没有 salt 邻接的 32 字节 key
- 微信 4.2.1.11 改变了密钥存储方式

### 3. 明文 SQLite 页在内存中（SQLCipher 页缓存）
- 找到 102 个明文页头（"SQLite format 3\0"）
- 页结构确认：page_size=4096, reserved=80（IV16+HMAC64），SQLCipher 4 格式
- 但 key 仍非明文——SQLCipher 解密后缓存明文页，key 材料不在页附近

### 4. key_info.dat 不是直接密钥存储
- 路径：%AppData%\Tencent\xwechat\login\<account>\key_info.dat（179-180 字节）
- 结构：protobuf-like，field 13 含 0000006e b001，field 21 含 30 字节数据
- 测试失败：DPAPI 解密（所有偏移/长度组合）、PBKDF2 派生（SHA512/SHA1/SHA256 × 256000/64000 迭代）均无法解密 DB
- 结论：存储的是登录凭据或会话密钥，不是 DB 页面密钥

### 5. SQLCipher 完全内部实现 KDF/AES
- Weixin.dll (205MB) 不导出 sqlite3_key/sqlite3_open 符号
- 静态链接 OpenSSL（EVP_ 字符串 84 次，AES 字符串 241 次）
- **Frida hook bcrypt.dll 的 BCryptDeriveKeyPBKDF2/BCryptGenerateSymmetricKey/BCryptCreateHash/BCryptHashData/BCryptFinishHash：spawn + 登录场景下 0 次调用**
- 微信在启动时一次性打开所有 DB，之后缓存 key 在内存中，不再调用系统 KDF

### 6. wx-cli 捆绑的 SQLCipher 版本兼容
- rusqlite 0.31 + libsqlite3-sys 0.28.0 → SQLCipher 4.5.6
- 与微信的 SQLCipher 4.x 参数兼容（page_size 4096、HMAC-SHA512、reserved 80）
- 问题不在解密端，而在密钥提取端

## 解决方案路径（按可行性排序）

### 方案 1：Hook SQLCipher 内部函数（推荐方向，但实现复杂）
由于微信静态链接 SQLCipher 且完全内部实现 KDF/AES，需要：
1. 在 Weixin.dll 中定位 SQLCipher 的 key 设置函数（通过特征码扫描或交叉引用分析）
2. 用 Frida Interceptor.attach hook，捕获 32 字节 key 参数
3. 触发条件：重启微信或打开新会话（冷分片加载时会重新设置 key）

**状态**：rea MCP 的 Ghidra/IDA provider 未配置（GHIDRA_INSTALL_DIR 未设置），静态分析受限；动态 hook 可行但需要找到函数地址。

### 方案 2：Hook Weixin.dll 内部的 SQLCipher 函数（已验证存在但需定位）
- Weixin.dll 中有 AES/EVP_/PBKDF2 字符串（静态链接 OpenSSL）
- 需要反汇编 Weixin.dll 找到 SQLCipher 的 key 设置路径
- 可能的位置：sqlcipher_key、sqlite3_key、sqlcipher_codec_pk_key_set 等内部函数

### 方案 3：改进内存扫描模式（当前代码已部分实现）
本轮已加的 salt 邻接搜索在 4.2.1.11 上无效（1350 候选全灭），说明 key 存储位置完全改变。下一步应：
- 搜索 SQLCipher 内部的 key 派生上下文（KDF 输出缓存）
- 搜索 32 字节高熵数据块 + SQLCipher 验证（穷举代价高）
- 分析微信启动时序，在 key 设置瞬间抓取

### 方案 4：手动提取（当前唯一可靠方案）
```powershell
# 1. 用 Frida 手动 hook 微信进程的 key 设置路径
frida -p <Weixin_PID> -l hook_sqlite3_key.js
# 2. 重启微信，捕获 key
# 3. 写入 wx-cli
wx key set "contact/contact.db" "<32-byte-hex-key>"
```

## 下一步行动建议

1. **短期**：配置 Ghidra（GHIDRA_INSTALL_DIR + Java 21）做 Weixin.dll 静态分析，定位 SQLCipher key 函数
2. **中期**：根据静态分析结果，用 Frida hook 内部函数捕获 key
3. **长期**：改进 wx-cli 扫描器的模式匹配，支持 4.2.1.11 的密钥存储格式
4. **代码**：本轮的扫描器改进（多进程扫描、salt 邻接搜索）虽未在 4.2.1.11 上命中，但逻辑正确且 cargo check 通过，可考虑保留

## 附录：验证脚本与数据

- 内存 salt 搜索：Frida 17.31.1，扫描所有可读区域（<200MB），PID 300 命中 6 次
- 候选 key 验证：wx-cli key set 命令（内部用 SQLCipher 4.5.6 验证 HMAC）
- DPAPI 测试：CryptUnprotectData 所有偏移/长度组合
- PBKDF2 测试：SHA512/SHA1/SHA256 × 256000/64000 迭代
- WAL header：magic 0x377f0682, format 3007000, page_size 4096
- 明文页扫描：102 个 "SQLite format 3\0" 命中，reserved=80 确认 SQLCipher 4
- bcrypt hook：spawn + 登录场景 0 次调用（PBKDF2/GenerateSymmetricKey/CreateHash/HashData/FinishHash）

## 结论

**Windows WeChat 4.2.1.11 的数据库密钥提取需要深度 hook 或手动干预。**

微信 4.2.1.11 的密钥管理机制：
1. 静态链接 SQLCipher + OpenSSL，无导出符号
2. Key 不以明文格式（hex 字符串或 salt 邻接）存储在内存中
3. Key 在启动时一次性派生并缓存，之后不再调用系统 KDF（bcrypt.dll）
4. SQLCipher 完全内部实现 PBKDF2/AES/HMAC
5. key_info.dat 存储登录凭据，不是 DB 密钥
6. 明文 SQLite 页在内存中（SQLCipher 页缓存），但 key 材料不在页附近

wx-cli 的自动扫描在 macOS/Linux 上可能仍然有效（取决于微信版本），但在 Windows 4.2.1.11 上需要手动干预或等待微信未来版本改变密钥存储方式。

本轮的代码改进（多进程扫描、salt 邻接搜索）是正确方向，但需要新的模式匹配策略（如 hook SQLCipher 内部函数）才能命中 4.2.1.11 的密钥存储格式。
## 附录：V2 图片 AES key 磁盘派生（4.2.1.11 已验证）

本轮逆向在 Windows 4.2.1.11 上完全破解了 V2 图片（`.dat`）的解码材料来源，**不再需要微信进程在线或管理员权限**：

### 算法（已用真实账号数据端到端验证）

1. **AES key**：`md5(str(uin) + wxid)` 的十六进制字符串前 16 字节（ASCII）。
   - `wxid` 取规范化形式（`chen-0610_0c56` → `chen-0610`），实测用规范化形式命中。
   - 例：uin=220135775、wxid=`chen-0610` → key=`a0c52c4e10bc6d8a`。
2. **uin 搜索**：枚举 2^32，用 `md5(str(uin))` 原始摘要前 2 字节 == wxid 目录后缀（4 hex，如 `0c56`）过滤，
   再对候选做 AES-ECB 模板反验（V2 `.dat` 头 15 字节后的 16 字节块解密应为图片签名）。
   全量扫描在 8 核机器上约 6 分钟。
3. **xor_key**：V2 `.dat` 尾部是图片数据真实结尾再 XOR 单字节 key：
   - JPEG 以 `0xff 0xd9` 结束 → 尾字节 = `0xd9 ^ xor_key`；
   - PNG 的 IEND CRC 以 `0x82` 结束 → 尾字节 = `0x82 ^ xor_key`。
   - 旧实现只投 `0xd9` 一票，PNG 占比高的账号会平局（实测 21:21）。
   - 新实现收集尾字节后做**双众数一致性判定**：找 (b1,b2) 使 `b1^0xd9 == b2^0x82` 且票数之和最大。
   - 实测 16314 个 `.dat`：`0x86`（JPEG，6414 个）与 `0xdd`（PNG，4064 个）都指向 `xor_key = 0x5f = uin & 0xff`，与 macOS 规则一致。

### 实现位置

- `src/attachment/image_key/mod.rs`：`derive_xor_key_from_v2_dat` 双众数投票。
- `src/attachment/image_key/windows.rs`：`derive_key_from_disk` 磁盘派生主路径 + 内存扫描 fallback；
  成功后经 `image_key_file` 缓存（默认 `<db_dir>/.image_key_cache.json`），后续提取零开销。

### 验证记录

- `wx extract` 端到端：95901 字节 PNG，签名/IEND 完整。
- 删除缓存后重跑：磁盘派生路径独立命中，缓存重新生成 `aes_key=a0c52c4e10bc6d8a, xor_key=95(0x5f)`。
- `cargo test image_key`：4 passed。

## 更新：Windows 4.2.1.11 数据库密钥自动提取已跑通（2026-12-12）

早前结论"4.2.1.11 无法自动提取数据库密钥"已被推翻。本轮用 Frida 验证 + 实跑确认：

### 实测结果

- `wx key extract`（无需 sudo/管理员）：**341 个候选 key，20/20 个数据库全部匹配**。
- 此前报告"299 候选 0/20 匹配"是旧扫描器/旧样本的结论，现扫描器的 WCDB XOR 模式匹配已覆盖。

### Frida 动态验证（机制确认）

- contact.db 的 32 字节 raw key **不以原始字节形式**常驻任何 Weixin.exe 进程内存
 （5 个进程 × 全区域扫描 raw key 字节 = 0 命中）。
- 但完整的 99 字节 `x'<64hex_key><32hex_salt>'` 字符串以 **WCDB 固定 32 字节循环 XOR 混淆**
  形式存在于主进程（PID 26368）的一个 `rw-` 私有区域（0x1ecbc6f4000，1.4MB）中，命中 1 处。
- 解码后与 all_keys.json 中 contact.db 的 enc_key + salt 完全一致。
- 这解释了为什么 raw-key 字节扫描找不到，而 `x'...'` 字符串模式（明文或 XOR 混淆）能命中。

### 对 wx-cli 的意义

- Windows 4.2.1.11 的数据库密钥提取主路径 = 扫 Weixin.exe 内存中的
  `x'<key><salt>'` 字符串（明文 + `WCDB_CIPHER_XOR_MASK` XOR 混淆两种形态），
  再用 SQLCipher HMAC-SHA512（`pbkdf2_sha512(key, salt^0x3a, 2)` 派生 mac_key）对每页反验。
- 图片 V2 key 与数据库 key 是两条独立路径：图片 key 可纯磁盘派生（见上一节），
  数据库 key 需要微信进程在运行（内存扫描）。
