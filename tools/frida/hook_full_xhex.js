// hook_full_xhex.js - scan for the FULL 99-byte x'...' pattern, plain and XOR
const MASK = [0xd2,0xc7,0x44,0x24,0x58,0x02,0x00,0x00,0x00,0x48,0x89,0x44,0x24,0x50,0x48,0x8b,0x45,0x00,0x48,0x84,0x4c,0x24,0x48,0x48,0x89,0x44,0x25,0x40,0x48,0x58,0x4c,0x24];
const KEY_HEX = '49b25fbf3417e36a92cd51d416fa13c641ab8b92a9a4027ce4df90d535b72df4';
const SALT_HEX = 'c9930b2402c1bf138af585289b8eebd5';
const full = "x'" + KEY_HEX + SALT_HEX + "'";

function toHex(str) { return Array.from(str).map(c => c.charCodeAt(0).toString(16).padStart(2,'0')).join(''); }

function xorStr(str) {
    return Array.from(str).map((c, i) => String.fromCharCode(c.charCodeAt(0) ^ MASK[i % 32])).join('');
}

function scan() {
    const ranges = Process.enumerateRanges('r--');
    let plain = 0, xored = 0;
    const plainPat = toHex(full);
    const xorPat = toHex(xorStr(full));
    for (const range of ranges) {
        if (range.size > 200*1024*1024) continue;
        try { plain += Memory.scanSync(range.base, range.size, plainPat).length; } catch(e) {}
        try { xored += Memory.scanSync(range.base, range.size, xorPat).length; } catch(e) {}
    }
    send({t:'done', plain, xored});
}
setTimeout(scan, 0);