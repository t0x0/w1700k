# SPDX-License-Identifier: MIT
"""Unit tests for firmware/aes.py 3-tier AES-128-CBC backends (openssl, cryptography, pure-Python)."""
from __future__ import annotations

import builtins
import importlib.util
from pathlib import Path
import random
import shutil
import sys
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
_SPEC = importlib.util.spec_from_file_location('w1700k_firmware_aes', ROOT / 'firmware/aes.py')
assert _SPEC is not None and _SPEC.loader is not None
aes = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(aes)

try:
    import cryptography.hazmat.primitives.ciphers  # noqa: F401
    HAS_CRYPTOGRAPHY = True
except ImportError:
    HAS_CRYPTOGRAPHY = False

HAS_OPENSSL = shutil.which('openssl') is not None


class FirmwareAesTest(unittest.TestCase):
    """Verify byte-exact FIPS-197 & SP 800-38A compliance and 3-tier fallback parity."""

    def test_fips197_appendix_b_and_c1_known_answer_vectors(self):
        # NIST FIPS-197 Appendix B
        key_b = bytes.fromhex('2b7e151628aed2a6abf7158809cf4f3c')
        pt_b = bytes.fromhex('3243f6a8885a308d313198a2e0370734')
        ct_b = bytes.fromhex('3925841d02dc09fbdc118597196a0b32')
        rk_b = aes._aes128_expand_key(key_b)
        self.assertEqual(aes._aes128_encrypt_block(pt_b, rk_b), ct_b)
        self.assertEqual(aes._aes128_decrypt_block(ct_b, rk_b), pt_b)

        # NIST FIPS-197 Appendix C.1 (AES-128)
        key_c1 = bytes.fromhex('000102030405060708090a0b0c0d0e0f')
        pt_c1 = bytes.fromhex('00112233445566778899aabbccddeeff')
        ct_c1 = bytes.fromhex('69c4e0d86a7b0430d8cdb78070b4c55a')
        rk_c1 = aes._aes128_expand_key(key_c1)
        self.assertEqual(aes._aes128_encrypt_block(pt_c1, rk_c1), ct_c1)
        self.assertEqual(aes._aes128_decrypt_block(ct_c1, rk_c1), pt_c1)

        # All-zero key & all-zero block KAT: AES-128(0^128, 0^128)
        ct_zero = bytes.fromhex('66e94bd4ef8a2c3b884cfa59ca342b2e')
        self.assertEqual(aes._cbc_pure_python(bytes(16), encrypt=True), ct_zero)
        self.assertEqual(aes._cbc_pure_python(ct_zero, encrypt=False), bytes(16))

    def test_sp800_38a_f2_cbc_multiblock_vectors(self):
        # NIST SP 800-38A Section F.2.1 (CBC-AES128.Encrypt) & F.2.2 (CBC-AES128.Decrypt)
        key = bytes.fromhex('2b7e151628aed2a6abf7158809cf4f3c')
        iv = bytes.fromhex('000102030405060708090a0b0c0d0e0f')
        plaintext = bytes.fromhex(
            '6bc1bee22e409f96e93d7e117393172a'
            'ae2d8a571e03ac9c9eb76fac45af8e51'
            '30c81c46a35ce411e5fbc1191a0a52ef'
            'f69f2445df4f9b17ad2b417be66c3710'
        )
        ciphertext = bytes.fromhex(
            '7649abac8119b246cee98e9b12e9197d'
            '5086cb9b507219ee95db113a917678b2'
            '73bed6b8e3c1743b7116e69e22229516'
            '3ff1caa1681fac09120eca307586e1a7'
        )
        self.assertEqual(aes._cbc_pure_python(plaintext, encrypt=True, key=key, iv=iv), ciphertext)
        self.assertEqual(aes._cbc_pure_python(ciphertext, encrypt=False, key=key, iv=iv), plaintext)

    def test_validation_and_empty_input(self):
        self.assertEqual(aes.cbc_zero(b'', encrypt=True), b'')
        self.assertEqual(aes.cbc_zero(b'', encrypt=False), b'')
        self.assertEqual(aes._cbc_pure_python(b'', encrypt=True), b'')
        self.assertEqual(aes._cbc_pure_python(b'', encrypt=False), b'')
        for bad_len in (1, 7, 15, 17, 31):
            with self.assertRaises(ValueError):
                aes.cbc_zero(bytes(bad_len), encrypt=True)
            with self.assertRaises(ValueError):
                aes._cbc_pure_python(bytes(bad_len), encrypt=False)
        for bad_key_iv in (b'', b'short', b'x' * 15, b'x' * 17, b'x' * 32):
            with self.assertRaises(ValueError):
                aes._cbc_pure_python(bytes(16), encrypt=True, key=bad_key_iv)
            with self.assertRaises(ValueError):
                aes._cbc_pure_python(bytes(16), encrypt=True, iv=bad_key_iv)
            with self.assertRaises(ValueError):
                aes._cbc_pure_python(b'', encrypt=True, iv=bad_key_iv)

    def test_byte_for_byte_identity_across_all_available_backends(self):
        rng = random.Random(0x1700A5E)
        payloads = [
            bytes(16),
            bytes(64),
            bytes(range(16)),
            bytes(rng.getrandbits(8) for _ in range(16)),
            bytes(rng.getrandbits(8) for _ in range(48)),
            bytes(rng.getrandbits(8) for _ in range(1024)),
        ]
        openssl_path = shutil.which('openssl')

        for pt in payloads:
            ct_py = aes._cbc_pure_python(pt, encrypt=True)
            self.assertEqual(aes._cbc_pure_python(ct_py, encrypt=False), pt)

            if openssl_path:
                ct_ossl = aes._cbc_zero_openssl(pt, encrypt=True, openssl=openssl_path)
                self.assertEqual(ct_py, ct_ossl, f'pure-Python vs openssl mismatch (len={len(pt)})')
                self.assertEqual(aes._cbc_zero_openssl(ct_ossl, encrypt=False, openssl=openssl_path), pt)

            if HAS_CRYPTOGRAPHY:
                ct_crypto = aes._cbc_zero_cryptography(pt, encrypt=True)
                self.assertEqual(ct_py, ct_crypto, f'pure-Python vs cryptography mismatch (len={len(pt)})')
                self.assertEqual(aes._cbc_zero_cryptography(ct_crypto, encrypt=False), pt)

    def test_fallback_dispatch_when_openssl_absent_and_when_cryptography_absent(self):
        pt = bytes.fromhex(
            '00112233445566778899aabbccddeeff'
            'ffeeddccbbaa99887766554433221100'
        )
        expected_ct = aes._cbc_pure_python(pt, encrypt=True)

        # 1. Mock shutil.which('openssl') -> None: must succeed without SystemExit!
        with mock.patch.object(aes.shutil, 'which', return_value=None):
            ct = aes.cbc_zero(pt, encrypt=True)
            self.assertEqual(ct, expected_ct)
            self.assertEqual(aes.cbc_zero(ct, encrypt=False), pt)

        # 2. Mock BOTH openssl=None AND cryptography ImportError -> hits pure-Python tier
        real_import = builtins.__import__

        def _block_cryptography(name, *args, **kwargs):
            if name == 'cryptography' or name.startswith('cryptography.'):
                raise ImportError('simulated missing cryptography')
            return real_import(name, *args, **kwargs)

        with mock.patch.object(aes.shutil, 'which', return_value=None), \
             mock.patch.object(builtins, '__import__', side_effect=_block_cryptography), \
             mock.patch.object(aes, '_cbc_pure_python', wraps=aes._cbc_pure_python) as m_pure:
            ct_pure = aes.cbc_zero(pt, encrypt=True)
            pt_pure = aes.cbc_zero(ct_pure, encrypt=False)
        self.assertEqual(ct_pure, expected_ct)
        self.assertEqual(pt_pure, pt)
        self.assertEqual(m_pure.call_count, 2)

        # 3. When cryptography IS available and openssl is None, hits cryptography tier
        if HAS_CRYPTOGRAPHY:
            with mock.patch.object(aes.shutil, 'which', return_value=None), \
                 mock.patch.object(aes, '_cbc_zero_cryptography', wraps=aes._cbc_zero_cryptography) as m_crypto:
                ct_c = aes.cbc_zero(pt, encrypt=True)
                pt_c = aes.cbc_zero(ct_c, encrypt=False)
            self.assertEqual(ct_c, expected_ct)
            self.assertEqual(pt_c, pt)
            self.assertEqual(m_crypto.call_count, 2)


if __name__ == '__main__':
    unittest.main()
