"""RSA-2048 ile anahtar dağıtımı — Gürkan Kaya.

1. Sunucu 2048 bitlik RSA anahtar çifti üretir, açık anahtarı (DER) istemciye yollar.
2. İstemci rastgele 16 byte'lık AES anahtarı üretir, RSA-OAEP (SHA-256) ile şifreleyip yollar.
3. Sunucu gizli anahtarıyla çözer; iki tarafta da aynı AES anahtarı olur.
"""

import os

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from common.config import AES_KEY_SIZE
from crypto.key_exchange import register
from crypto.key_exchange.base import KeyExchange


def _oaep() -> padding.OAEP:
    return padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)


@register
class RsaKeyExchange(KeyExchange):
    name = "rsa"
    description = "RSA-2048"

    def __init__(self):
        self._private_key = None

    def server_start(self) -> bytes:
        self._private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        return self._private_key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )

    def client_respond(self, server_message: bytes) -> tuple[bytes, bytes]:
        public_key = serialization.load_der_public_key(server_message)
        aes_key = os.urandom(AES_KEY_SIZE)
        return public_key.encrypt(aes_key, _oaep()), aes_key

    def server_finish(self, client_message: bytes) -> bytes:
        return self._private_key.decrypt(client_message, _oaep())
