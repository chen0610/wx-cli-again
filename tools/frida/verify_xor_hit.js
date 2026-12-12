// verify_xor_hit.js - read and decode the XOR-obfuscated x'...' string at the found address
const MASK = [0xd2,0xc7,0x44,0x24,0x58,0x02,0x00,0x00,0x00,0x48,0x89,0x44,0x24,0x50,0x48,0x8b,0x45,0x00,0x48,0x84,0x4c,0x24,0x48,0x48,0x89,0x44,0x25,0x40,0x48,0x58,0x4c,0x24];
const KEY_HEX = '49b25fbf3417e36a92cd51d416fa13c641ab8b92a9a4027ce4df90d535b72df4';
const SALT_HEX = 'c9930b2402c1bf138af585289b8eebd5';
const full = "x'" + KEY_HEX + SALT_HEX + "'";
function toHex(str) { return Array.from(str).map(c => c.charCodeAt(0).toString(16).padStart(2,'0')).join(''); }
function xorStr(str) { return Array.from(str).map((c, i) => String.fromCharCode(c.charCodeAt(0) ^ MASK[i % 32])).join(''); }
function scan() {
    const ranges = Process.enumerateRanges('r--');
    const xorPat = toHex(xorStr(full));
    for (const range of ranges) {
        if (range.size > 200*1024*1024) continue;
        try {
            const hits = Memory.scanSync(range.base, range.size, xorPat);
            for (const m of hits) {
                // read back the 99 bytes and decode
                const raw = m.address.readByteArray(99);
                const bytes = new Uint8Array(raw);
                let decoded = '';
                for (let i = 0; i < 99; i++) decoded += String.fromCharCode(bytes[i] ^ MASK[i % 32]);
                send({t:'hit', addr: m.address.toString(), region: range.base.toString(), decoded});
            }
        } catch(e) {}
    }
    send({t:'done'});
}
setTimeout(scan, 0);