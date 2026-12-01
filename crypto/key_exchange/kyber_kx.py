"""Kyber (ML-KEM-768, FIPS 203) ile anahtar dağıtımı — Gürkan Kaya.

1. Sunucu ML-KEM-768 anahtar çifti üretir, açık anahtarı (1184 byte) yollar.
2. İstemci kapsüller (encapsulate): ortak sır + şifreli metin (1088 byte) elde eder,
   şifreli metni sunucuya yollar.
3. Sunucu kendi gizli anahtarıyla açar (decapsulate); aynı ortak sırrı bulur.
Ortak sırdan HKDF-SHA256 ile 16 byte'lık AES anahtarı türetilir.

Gerçekleme: `kyber-py` paketi (saf Python; eğitim amaçlıdır, üretimde kullanılmamalı).
"""

from kyber_py.ml_kem import ML_KEM_768

from crypto.key_exchange import register
from crypto.key_exchange._kdf import derive_aes_key
from crypto.key_exchange.base import KeyExchange


@register
class KyberKeyExchange(KeyExchange):
    name = "kyber"
    description = "Kyber (ML-KEM-768)"

    def __init__(self):
        self._decapsulation_key = None

    def server_start(self) -> bytes:
        encapsulation_key, self._decapsulation_key = ML_KEM_768.keygen()
        return encapsulation_key

    def client_respond(self, server_message: bytes) -> tuple[bytes, bytes]:
        shared_secret, ciphertext = ML_KEM_768.encaps(server_message)
        return ciphertext, derive_aes_key(shared_secret)

    def server_finish(self, client_message: bytes) -> bytes:
        return derive_aes_key(ML_KEM_768.decaps(self._decapsulation_key, client_message))
