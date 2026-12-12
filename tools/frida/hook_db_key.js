// hook_db_key.js - Frida hook to capture DB keys from Weixin.exe
// Strategy: hook the function that sets the encryption key for SQLCipher/WCDB
// We know from the binary that Weixin.dll has 'AesKey<128>::AesKey' and 'cipher.key().size() == 32'
// Also 'filekey %_ aes_method:%_, aeskey:%_, aes_initial_iv:%_'
// Let's hook the string formatting that logs the key, or hook the AES key constructor

// First approach: hook the log statement that prints the key
// 'filekey %_ aes_method:%_, aeskey:%_, aes_initial_iv:%_'
// This is a log format string - if we can find where it's used, we can hook it

// Second approach: hook sqlite3_key directly
// Weixin.dll statically links SQLCipher, so sqlite3_key is internal
// But we can hook the AES key derivation function

// Third approach: scan memory for the known key pattern
// We know the keys from all_keys.json - let's verify they're in memory

// Fourth approach (most promising): hook the function that reads/decrypts DB pages
// The function 'InitCipherConfig' at 0x1896b1cb0 was found earlier
// And 'AesKey<128>::AesKey' at 0x1896b1d2b

// Let's try: attach to the main Weixin process and scan memory for known keys
// to confirm they're in memory, then figure out where they come from

const TARGET_PID = 26368; // main Weixin process

// Known keys from all_keys.json
const KNOWN_KEYS = [
    '49b25fbf3417e36a92cd51d416fa13c641ab8b92a9a4027ce4df90d535b72df4', // contact.db
    '1ce0096ce506f8e5272df0050d97025d7771ccadeb798d19bc1b76c585f8f351', // bizchat.db
    'faa79c686d4b' + '0'.repeat(52), // session.db partial
];

// Actually let's just scan for the raw bytes of the contact.db key
const CONTACT_KEY_HEX = '49b25fbf3417e36a92cd51d416fa13c641ab8b92a9a4027ce4df90d535b72df4';
const CONTACT_KEY_BYTES = null; // will be set at runtime

function hexToBytes(hex) {
    const bytes = new Uint8Array(hex.length / 2);
    for (let i = 0; i < hex.length; i += 2) {
        bytes[i / 2] = parseInt(hex.substr(i, 2), 16);
    }
    return bytes;
}

function bytesToHex(bytes) {
    return Array.from(bytes).map(b => b.toString(16).padStart(2, '0')).join('');
}

// Scan all readable memory regions for the contact.db key
function scanForKey() {
    const keyBytes = hexToBytes(CONTACT_KEY_HEX);
    const ranges = Process.enumerateRanges('r--');
    let found = 0;
    for (const range of ranges) {
        if (range.size > 100 * 1024 * 1024) continue; // skip huge regions
        try {
            const matches = Memory.scanSync(range.base, range.size, 
                Array.from(keyBytes).map(b => b.toString(16).padStart(2, '0')).join(''));
            for (const match of matches) {
                found++;
                send({type: 'key_found', address: match.address.toString(), range: range.base.toString(), size: range.size});
            }
        } catch(e) {}
    }
    send({type: 'scan_done', found: found});
}

setTimeout(scanForKey, 0);
