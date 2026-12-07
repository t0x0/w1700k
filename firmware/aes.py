# SPDX-License-Identifier: MIT
"""AES-128-CBC with an all-zero key and IV, the cipher of MT7996 firmware containers.

The ROM patch body and every encrypted WM region use it, with the IV reset per region.
Three backends are supported in priority order so firmware builds work on Linux, macOS,
and Windows with zero required external dependencies:
  1. ``openssl`` CLI on PATH (fast native path on Linux/Docker)
  2. ``cryptography`` Python library when installed (zero subprocess overhead)
  3. Self-contained pure-Python FIPS-197 AES-128-CBC fallback
"""
import shutil
import subprocess

_ZERO_HEX = '00' * 16
_ZERO_BYTES = bytes(16)

# FIPS-197 Figure 7 AES S-box.
_SBOX = (
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
)
_INV_SBOX = tuple(_SBOX.index(i) for i in range(256))
_RCON = (0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36)


def _gf_mul_table(factor: int) -> tuple[int, ...]:
    table = []
    for x in range(256):
        acc, a, b = 0, x, factor
        for _ in range(8):
            if b & 1:
                acc ^= a
            a = ((a << 1) ^ 0x1b) & 0xff if (a & 0x80) else (a << 1)
            b >>= 1
        table.append(acc)
    return tuple(table)


_MUL2 = _gf_mul_table(2)
_MUL3 = _gf_mul_table(3)
_MUL9 = _gf_mul_table(9)
_MUL11 = _gf_mul_table(11)
_MUL13 = _gf_mul_table(13)
_MUL14 = _gf_mul_table(14)


def _aes128_expand_key(key: bytes) -> tuple[tuple[int, ...], ...]:
    """FIPS-197 Section 5.2 KeyExpansion for AES-128 -> 11 round keys of 16 bytes."""
    if len(key) != 16:
        raise ValueError(f'AES-128 key must be 16 bytes, got {len(key)}')
    w = list(key)
    for rnd in range(10):
        t0, t1, t2, t3 = _SBOX[w[-3]] ^ _RCON[rnd], _SBOX[w[-2]], _SBOX[w[-1]], _SBOX[w[-4]]
        for j in range(4):
            w.append(w[-16] ^ (t0, t1, t2, t3)[j])
        for _ in range(12):
            w.append(w[-16] ^ w[-4])
    return tuple(tuple(w[i:i + 16]) for i in range(0, 176, 16))


_ZERO_ROUND_KEYS = _aes128_expand_key(_ZERO_BYTES)


def _aes128_encrypt_block(block: bytes, round_keys: tuple[tuple[int, ...], ...]) -> bytes:
    """FIPS-197 Section 5.1 Cipher for one 16-byte block."""
    sbox, m2, m3 = _SBOX, _MUL2, _MUL3
    rk = round_keys[0]
    s0, s1, s2, s3 = block[0] ^ rk[0], block[1] ^ rk[1], block[2] ^ rk[2], block[3] ^ rk[3]
    s4, s5, s6, s7 = block[4] ^ rk[4], block[5] ^ rk[5], block[6] ^ rk[6], block[7] ^ rk[7]
    s8, s9, s10, s11 = block[8] ^ rk[8], block[9] ^ rk[9], block[10] ^ rk[10], block[11] ^ rk[11]
    s12, s13, s14, s15 = block[12] ^ rk[12], block[13] ^ rk[13], block[14] ^ rk[14], block[15] ^ rk[15]

    for rnd in range(1, 10):
        rk = round_keys[rnd]
        # SubBytes + ShiftRows
        a0, a1, a2, a3 = sbox[s0], sbox[s5], sbox[s10], sbox[s15]
        b0, b1, b2, b3 = sbox[s4], sbox[s9], sbox[s14], sbox[s3]
        c0, c1, c2, c3 = sbox[s8], sbox[s13], sbox[s2], sbox[s7]
        d0, d1, d2, d3 = sbox[s12], sbox[s1], sbox[s6], sbox[s11]
        # MixColumns + AddRoundKey
        s0, s1 = m2[a0] ^ m3[a1] ^ a2 ^ a3 ^ rk[0], a0 ^ m2[a1] ^ m3[a2] ^ a3 ^ rk[1]
        s2, s3 = a0 ^ a1 ^ m2[a2] ^ m3[a3] ^ rk[2], m3[a0] ^ a1 ^ a2 ^ m2[a3] ^ rk[3]
        s4, s5 = m2[b0] ^ m3[b1] ^ b2 ^ b3 ^ rk[4], b0 ^ m2[b1] ^ m3[b2] ^ b3 ^ rk[5]
        s6, s7 = b0 ^ b1 ^ m2[b2] ^ m3[b3] ^ rk[6], m3[b0] ^ b1 ^ b2 ^ m2[b3] ^ rk[7]
        s8, s9 = m2[c0] ^ m3[c1] ^ c2 ^ c3 ^ rk[8], c0 ^ m2[c1] ^ m3[c2] ^ c3 ^ rk[9]
        s10, s11 = c0 ^ c1 ^ m2[c2] ^ m3[c3] ^ rk[10], m3[c0] ^ c1 ^ c2 ^ m2[c3] ^ rk[11]
        s12, s13 = m2[d0] ^ m3[d1] ^ d2 ^ d3 ^ rk[12], d0 ^ m2[d1] ^ m3[d2] ^ d3 ^ rk[13]
        s14, s15 = d0 ^ d1 ^ m2[d2] ^ m3[d3] ^ rk[14], m3[d0] ^ d1 ^ d2 ^ m2[d3] ^ rk[15]

    rk = round_keys[10]
    return bytes((
        sbox[s0] ^ rk[0], sbox[s5] ^ rk[1], sbox[s10] ^ rk[2], sbox[s15] ^ rk[3],
        sbox[s4] ^ rk[4], sbox[s9] ^ rk[5], sbox[s14] ^ rk[6], sbox[s3] ^ rk[7],
        sbox[s8] ^ rk[8], sbox[s13] ^ rk[9], sbox[s2] ^ rk[10], sbox[s7] ^ rk[11],
        sbox[s12] ^ rk[12], sbox[s1] ^ rk[13], sbox[s6] ^ rk[14], sbox[s11] ^ rk[15],
    ))


def _aes128_decrypt_block(block: bytes, round_keys: tuple[tuple[int, ...], ...]) -> bytes:
    """FIPS-197 Section 5.3 InvCipher for one 16-byte block."""
    inv, m9, m11, m13, m14 = _INV_SBOX, _MUL9, _MUL11, _MUL13, _MUL14
    rk = round_keys[10]
    s0, s1, s2, s3 = block[0] ^ rk[0], block[1] ^ rk[1], block[2] ^ rk[2], block[3] ^ rk[3]
    s4, s5, s6, s7 = block[4] ^ rk[4], block[5] ^ rk[5], block[6] ^ rk[6], block[7] ^ rk[7]
    s8, s9, s10, s11 = block[8] ^ rk[8], block[9] ^ rk[9], block[10] ^ rk[10], block[11] ^ rk[11]
    s12, s13, s14, s15 = block[12] ^ rk[12], block[13] ^ rk[13], block[14] ^ rk[14], block[15] ^ rk[15]

    for rnd in range(9, 0, -1):
        rk = round_keys[rnd]
        # InvShiftRows + InvSubBytes + AddRoundKey
        a0, a1, a2, a3 = inv[s0] ^ rk[0], inv[s13] ^ rk[1], inv[s10] ^ rk[2], inv[s7] ^ rk[3]
        b0, b1, b2, b3 = inv[s4] ^ rk[4], inv[s1] ^ rk[5], inv[s14] ^ rk[6], inv[s11] ^ rk[7]
        c0, c1, c2, c3 = inv[s8] ^ rk[8], inv[s5] ^ rk[9], inv[s2] ^ rk[10], inv[s15] ^ rk[11]
        d0, d1, d2, d3 = inv[s12] ^ rk[12], inv[s9] ^ rk[13], inv[s6] ^ rk[14], inv[s3] ^ rk[15]
        # InvMixColumns
        s0 = m14[a0] ^ m11[a1] ^ m13[a2] ^ m9[a3]
        s1 = m9[a0] ^ m14[a1] ^ m11[a2] ^ m13[a3]
        s2 = m13[a0] ^ m9[a1] ^ m14[a2] ^ m11[a3]
        s3 = m11[a0] ^ m13[a1] ^ m9[a2] ^ m14[a3]
        s4 = m14[b0] ^ m11[b1] ^ m13[b2] ^ m9[b3]
        s5 = m9[b0] ^ m14[b1] ^ m11[b2] ^ m13[b3]
        s6 = m13[b0] ^ m9[b1] ^ m14[b2] ^ m11[b3]
        s7 = m11[b0] ^ m13[b1] ^ m9[b2] ^ m14[b3]
        s8 = m14[c0] ^ m11[c1] ^ m13[c2] ^ m9[c3]
        s9 = m9[c0] ^ m14[c1] ^ m11[c2] ^ m13[c3]
        s10 = m13[c0] ^ m9[c1] ^ m14[c2] ^ m11[c3]
        s11 = m11[c0] ^ m13[c1] ^ m9[c2] ^ m14[c3]
        s12 = m14[d0] ^ m11[d1] ^ m13[d2] ^ m9[d3]
        s13 = m9[d0] ^ m14[d1] ^ m11[d2] ^ m13[d3]
        s14 = m13[d0] ^ m9[d1] ^ m14[d2] ^ m11[d3]
        s15 = m11[d0] ^ m13[d1] ^ m9[d2] ^ m14[d3]

    rk = round_keys[0]
    return bytes((
        inv[s0] ^ rk[0], inv[s13] ^ rk[1], inv[s10] ^ rk[2], inv[s7] ^ rk[3],
        inv[s4] ^ rk[4], inv[s1] ^ rk[5], inv[s14] ^ rk[6], inv[s11] ^ rk[7],
        inv[s8] ^ rk[8], inv[s5] ^ rk[9], inv[s2] ^ rk[10], inv[s15] ^ rk[11],
        inv[s12] ^ rk[12], inv[s9] ^ rk[13], inv[s6] ^ rk[14], inv[s3] ^ rk[15],
    ))


def _cbc_pure_python(data: bytes, encrypt: bool, key: bytes = _ZERO_BYTES, iv: bytes = _ZERO_BYTES) -> bytes:
    """Pure-Python FIPS-197 AES-128-CBC without padding."""
    if len(key) != 16:
        raise ValueError(f'AES-128 key must be 16 bytes, got {len(key)}')
    if len(iv) != 16:
        raise ValueError(f'AES-128 IV must be 16 bytes, got {len(iv)}')
    if len(data) % 16:
        raise ValueError(f'{len(data)} bytes is not a whole number of AES blocks')
    if not data:
        return b''
    round_keys = _ZERO_ROUND_KEYS if key == _ZERO_BYTES else _aes128_expand_key(key)
    out = bytearray(len(data))
    prev = iv
    if encrypt:
        for off in range(0, len(data), 16):
            blk = bytes(data[off + i] ^ prev[i] for i in range(16))
            prev = _aes128_encrypt_block(blk, round_keys)
            out[off:off + 16] = prev
    else:
        for off in range(0, len(data), 16):
            ct = data[off:off + 16]
            pt = _aes128_decrypt_block(ct, round_keys)
            out[off:off + 16] = bytes(pt[i] ^ prev[i] for i in range(16))
            prev = ct
    return bytes(out)


def _cbc_zero_openssl(data: bytes, encrypt: bool, openssl: str) -> bytes:
    mode = '-e' if encrypt else '-d'
    result = subprocess.run(
        [openssl, 'enc', '-aes-128-cbc', mode, '-nopad', '-K', _ZERO_HEX, '-iv', _ZERO_HEX],
        input=data,
        capture_output=True,
    )
    if result.returncode or len(result.stdout) != len(data):
        raise SystemExit('openssl enc failed: ' + result.stderr.decode(errors='replace').strip())
    return result.stdout


def _cbc_zero_cryptography(data: bytes, encrypt: bool) -> bytes:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    cipher = Cipher(algorithms.AES(_ZERO_BYTES), modes.CBC(_ZERO_BYTES))
    ctx = cipher.encryptor() if encrypt else cipher.decryptor()
    return ctx.update(data) + ctx.finalize()


def cbc_zero(data: bytes, encrypt: bool) -> bytes:
    """Encrypt or decrypt whole 16-byte blocks with AES-128-CBC (all-zero key/IV, no padding)."""
    if len(data) % 16:
        raise ValueError(f'{len(data)} bytes is not a whole number of AES blocks')
    if not data:
        return b''
    openssl = shutil.which('openssl')
    if openssl:
        return _cbc_zero_openssl(data, encrypt, openssl)
    try:
        return _cbc_zero_cryptography(data, encrypt)
    except ImportError:
        return _cbc_pure_python(data, encrypt)
