"""ECC (ECDH, P-256 / secp256r1 eğrisi) ile anahtar dağıtımı — Gürkan Kaya.

DH ile aynı fikir, eliptik eğri üzerinde: iki taraf sıkıştırılmamış açık noktalarını
(65 byte) yollar, ortak sırdan HKDF-SHA256 ile 16 byte'lık AES anahtarı türetilir.
"""

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from crypto.key_exchange import register
from crypto.key_exchange._kdf import derive_aes_key
from crypto.key_exchange.base import KeyExchange

_CURVE = ec.SECP256R1()


def _public_bytes(private_key: ec.EllipticCurvePrivateKey) -> bytes:
    return private_key.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
    )


def _shared_secret(private_key: ec.EllipticCurvePrivateKey, peer_public: bytes) -> bytes:
    peer = ec.EllipticCurvePublicKey.from_encoded_point(_CURVE, peer_public)
    return private_key.exchange(ec.ECDH(), peer)


@register
class EcdhKeyExchange(KeyExchange):
    name = "ecdh"
    description = "ECC (ECDH P-256)"

    def __init__(self):
        self._private_key = None

    def server_start(self) -> bytes:
        self._private_key = ec.generate_private_key(_CURVE)
        return _public_bytes(self._private_key)

    def client_respond(self, server_message: bytes) -> tuple[bytes, bytes]:
        private_key = ec.generate_private_key(_CURVE)
        secret = _shared_secret(private_key, server_message)
        return _public_bytes(private_key), derive_aes_key(secret)

    def server_finish(self, client_message: bytes) -> bytes:
        return derive_aes_key(_shared_secret(self._private_key, client_message))
