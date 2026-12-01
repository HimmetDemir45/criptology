"""Diffie-Hellman (2048 bit) ile anahtar dağıtımı — Gürkan Kaya.

Parametreler RFC 3526'daki 2048 bitlik MODP grubudur (Grup 14, g = 2); iki taraf da
bu sabit parametreleri bilir, bu yüzden ağda yalnızca açık değerler (256 byte) gider.
Ortak sır HKDF-SHA256 ile 16 byte'lık AES anahtarına dönüştürülür.
"""

from cryptography.hazmat.primitives.asymmetric import dh

from crypto.key_exchange import register
from crypto.key_exchange._kdf import derive_aes_key
from crypto.key_exchange.base import KeyExchange

_P_HEX = (
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74"
    "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437"
    "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05"
    "98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB"
    "9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718"
    "3995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF"
)
P = int(_P_HEX, 16)
G = 2
_SIZE = 256  # 2048 bit = 256 byte


def _parameters() -> dh.DHParameters:
    return dh.DHParameterNumbers(P, G).parameters()


def _public_bytes(private_key: dh.DHPrivateKey) -> bytes:
    return private_key.public_key().public_numbers().y.to_bytes(_SIZE, "big")


def _shared_secret(private_key: dh.DHPrivateKey, peer_public: bytes) -> bytes:
    peer = dh.DHPublicNumbers(int.from_bytes(peer_public, "big"), dh.DHParameterNumbers(P, G)).public_key()
    return private_key.exchange(peer)


@register
class DiffieHellmanKeyExchange(KeyExchange):
    name = "dh"
    description = "Diffie-Hellman 2048"

    def __init__(self):
        self._private_key = None

    def server_start(self) -> bytes:
        self._private_key = _parameters().generate_private_key()
        return _public_bytes(self._private_key)

    def client_respond(self, server_message: bytes) -> tuple[bytes, bytes]:
        private_key = _parameters().generate_private_key()
        secret = _shared_secret(private_key, server_message)
        return _public_bytes(private_key), derive_aes_key(secret)

    def server_finish(self, client_message: bytes) -> bytes:
        return derive_aes_key(_shared_secret(self._private_key, client_message))
