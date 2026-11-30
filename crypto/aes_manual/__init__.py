"""Kütüphanesiz AES-128 — Yunus Özkan.

Blok şifresi crypto/aes_manual/core.py içindedir; burada çalışma modu ve dolgu var:
- CBC modu: her düz metin bloğu, şifrelenmeden önce bir önceki şifreli blokla
  (ilk blokta rastgele IV ile) XOR'lanır. Böylece aynı bloklar farklı şifrelenir.
- PKCS#7 dolgu: düz metin 16'nın katı olacak şekilde N tane N değerli byte ile
  doldurulur (tam katıysa 16 byte'lık bir dolgu bloğu eklenir).

Çıktı biçimi LibraryAES ile aynıdır: IV (16 byte) || şifreli metin. Bu sayede
sunucu ve istemcide `--aes manual` seçildiğinde başka hiçbir kod değişmez.
"""

import os

from common.config import AES_BLOCK_SIZE, AES_KEY_SIZE
from crypto.aes_manual.core import decrypt_block, encrypt_block, expand_key
from crypto.cipher import Cipher


def pkcs7_pad(data: bytes, block_size: int = AES_BLOCK_SIZE) -> bytes:
    n = block_size - len(data) % block_size
    return data + bytes([n]) * n


def pkcs7_unpad(data: bytes, block_size: int = AES_BLOCK_SIZE) -> bytes:
    if not data or len(data) % block_size:
        raise ValueError("Dolgulu veri uzunluğu geçersiz")
    n = data[-1]
    if not 1 <= n <= block_size or data[-n:] != bytes([n]) * n:
        raise ValueError("PKCS#7 dolgusu geçersiz")
    return data[:-n]


def _xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


class ManualAES(Cipher):
    name = "aes-manual"

    def __init__(self, key: bytes):
        if len(key) != AES_KEY_SIZE:
            raise ValueError(f"AES-128 anahtarı {AES_KEY_SIZE} byte olmalı, {len(key)} byte verildi")
        self.key = key
        self.round_keys = expand_key(key)  # 11 tur anahtarı bir kez hesaplanır

    def encrypt(self, plaintext: bytes, iv: bytes | None = None) -> bytes:
        """iv verilmezse rastgele üretilir (karşılaştırma testleri için dışarıdan verilebilir)."""
        iv = os.urandom(AES_BLOCK_SIZE) if iv is None else iv
        if len(iv) != AES_BLOCK_SIZE:
            raise ValueError("IV 16 byte olmalı")
        padded = pkcs7_pad(plaintext)
        out = [iv]
        previous = iv
        for i in range(0, len(padded), AES_BLOCK_SIZE):
            previous = encrypt_block(_xor(padded[i:i + AES_BLOCK_SIZE], previous), self.round_keys)
            out.append(previous)
        return b"".join(out)

    def decrypt(self, data: bytes) -> bytes:
        if len(data) < 2 * AES_BLOCK_SIZE or len(data) % AES_BLOCK_SIZE:
            raise ValueError("Şifreli veri uzunluğu geçersiz")
        previous = data[:AES_BLOCK_SIZE]
        out = []
        for i in range(AES_BLOCK_SIZE, len(data), AES_BLOCK_SIZE):
            block = data[i:i + AES_BLOCK_SIZE]
            out.append(_xor(decrypt_block(block, self.round_keys), previous))
            previous = block
        return pkcs7_unpad(b"".join(out))
