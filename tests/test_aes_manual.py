"""Kütüphanesiz AES-128 testleri — Yunus Özkan.

1. FIPS-197 standardındaki test vektörleri (Ek A.1, Ek B, Ek C.1)
2. NIST SP 800-38A CBC-AES128 vektörü (çalışma modu doğrulaması)
3. Aynı anahtar + IV ile kütüphaneli AES (cryptography) çıktısıyla birebir karşılaştırma
"""

import os
import unittest

from crypto.aes_lib import LibraryAES
from crypto.aes_manual import ManualAES, pkcs7_pad, pkcs7_unpad
from crypto.aes_manual.core import (
    INV_SBOX, SBOX, decrypt_block, encrypt_block, expand_key, gf_mul, mix_columns, inv_mix_columns,
)


class GaloisFieldTest(unittest.TestCase):
    def test_fips197_multiplication_examples(self):
        # FIPS-197 Bölüm 4.2: {57} • {83} = {c1}, {57} • {13} = {fe}
        self.assertEqual(gf_mul(0x57, 0x83), 0xC1)
        self.assertEqual(gf_mul(0x57, 0x13), 0xFE)


class SBoxTest(unittest.TestCase):
    def test_known_values(self):
        self.assertEqual(SBOX[0x00], 0x63)
        self.assertEqual(SBOX[0x53], 0xED)  # FIPS-197 Şekil 7 örneği
        self.assertEqual(SBOX[0xFF], 0x16)

    def test_inverse(self):
        self.assertEqual(sorted(SBOX), list(range(256)))  # permütasyon
        for a in range(256):
            self.assertEqual(INV_SBOX[SBOX[a]], a)


class RoundFunctionTest(unittest.TestCase):
    def test_mix_columns_roundtrip(self):
        state = list(os.urandom(16))
        original = list(state)
        mix_columns(state)
        inv_mix_columns(state)
        self.assertEqual(state, original)

    def test_mix_columns_known_column(self):
        # Bilinen örnek sütun: db 13 53 45 -> 8e 4d a1 bc
        state = [0xDB, 0x13, 0x53, 0x45] + [0] * 12
        mix_columns(state)
        self.assertEqual(state[:4], [0x8E, 0x4D, 0xA1, 0xBC])


class KeyExpansionTest(unittest.TestCase):
    def test_fips197_appendix_a1(self):
        round_keys = expand_key(bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c"))
        self.assertEqual(len(round_keys), 11)
        self.assertEqual(bytes(round_keys[1]).hex(), "a0fafe1788542cb123a339392a6c7605")
        self.assertEqual(bytes(round_keys[10]).hex(), "d014f9a8c9ee2589e13f0cc8b6630ca6")

    def test_wrong_key_length(self):
        with self.assertRaises(ValueError):
            expand_key(b"kisa")


class BlockCipherTest(unittest.TestCase):
    VECTORS = [
        # (anahtar, düz metin, şifreli metin)
        ("000102030405060708090a0b0c0d0e0f", "00112233445566778899aabbccddeeff",
         "69c4e0d86a7b0430d8cdb78070b4c55a"),  # FIPS-197 Ek C.1
        ("2b7e151628aed2a6abf7158809cf4f3c", "3243f6a8885a308d313198a2e0370734",
         "3925841d02dc09fbdc118597196a0b32"),  # FIPS-197 Ek B
    ]

    def test_fips197_vectors(self):
        for key, plain, cipher in self.VECTORS:
            round_keys = expand_key(bytes.fromhex(key))
            self.assertEqual(encrypt_block(bytes.fromhex(plain), round_keys).hex(), cipher)
            self.assertEqual(decrypt_block(bytes.fromhex(cipher), round_keys).hex(), plain)


class PaddingTest(unittest.TestCase):
    def test_pad_lengths(self):
        self.assertEqual(pkcs7_pad(b"A" * 15), b"A" * 15 + b"\x01")
        self.assertEqual(pkcs7_pad(b"A" * 16), b"A" * 16 + b"\x10" * 16)  # tam katta tam blok eklenir
        self.assertEqual(pkcs7_pad(b""), b"\x10" * 16)

    def test_unpad_rejects_bad_padding(self):
        for bad in (b"A" * 15 + b"\x00", b"A" * 14 + b"\x01\x02", b"A" * 15 + b"\x11", b"A" * 5):
            with self.assertRaises(ValueError):
                pkcs7_unpad(bad)


class ManualAESTest(unittest.TestCase):
    def test_nist_sp800_38a_cbc(self):
        # NIST SP 800-38A F.2.1 CBC-AES128 (4 blok). Örnekte dolgu yok; bizim çıktımızda
        # PKCS#7 yüzünden sona fazladan bir blok eklenir, ilk 4 blok aynı olmalı.
        key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
        iv = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
        plain = bytes.fromhex(
            "6bc1bee22e409f96e93d7e117393172a" "ae2d8a571e03ac9c9eb76fac45af8e51"
            "30c81c46a35ce411e5fbc1191a0a52ef" "f69f2445df4f9b17ad2b417be66c3710")
        expected = (
            "7649abac8119b246cee98e9b12e9197d" "5086cb9b507219ee95db113a917678b2"
            "73bed6b8e3c1743b7116e69e22229516" "3ff1caa1681fac09120eca307586e1a7")
        data = ManualAES(key).encrypt(plain, iv)
        self.assertEqual(data[:16], iv)
        self.assertEqual(data[16:16 + 64].hex(), expected)
        self.assertEqual(len(data), 16 + 64 + 16)

    def test_roundtrip(self):
        cipher = ManualAES(os.urandom(16))
        for size in (0, 1, 15, 16, 17, 100, 4096):
            msg = os.urandom(size)
            self.assertEqual(cipher.decrypt(cipher.encrypt(msg)), msg)

    def test_random_iv(self):
        cipher = ManualAES(os.urandom(16))
        self.assertNotEqual(cipher.encrypt(b"ayni mesaj"), cipher.encrypt(b"ayni mesaj"))

    def test_invalid_input(self):
        with self.assertRaises(ValueError):
            ManualAES(b"15 byte anahtar")
        with self.assertRaises(ValueError):
            ManualAES(os.urandom(16)).decrypt(b"\x00" * 20)


class CompareWithLibraryTest(unittest.TestCase):
    """Manuel AES ile kütüphaneli AES aynı anahtar ve IV ile aynı çıktıyı vermeli."""

    def test_same_output_with_same_iv(self):
        key, iv = os.urandom(16), os.urandom(16)
        manual = ManualAES(key)
        for msg in (b"", "Güvenli haberleşme".encode(), os.urandom(1000)):
            # LibraryAES rastgele IV kullandığı için çıktıdaki IV'yi alıp manuele veriyoruz
            lib_out = LibraryAES(key).encrypt(msg)
            self.assertEqual(manual.encrypt(msg, lib_out[:16]), lib_out)
            self.assertEqual(manual.encrypt(msg, iv), manual.encrypt(msg, iv))  # aynı IV -> aynı çıktı

    def test_interoperable(self):
        key = os.urandom(16)
        manual, lib = ManualAES(key), LibraryAES(key)
        msg = os.urandom(5000)
        self.assertEqual(lib.decrypt(manual.encrypt(msg)), msg)
        self.assertEqual(manual.decrypt(lib.encrypt(msg)), msg)


if __name__ == "__main__":
    unittest.main()
