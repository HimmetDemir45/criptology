"""Anahtar dağıtım yöntemlerinin ortak yardımcıları."""

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from common.config import AES_KEY_SIZE

_INFO = b"kriptoloji-aes128-anahtari"


def derive_aes_key(shared_secret: bytes) -> bytes:
    """Ortak sırdan HKDF-SHA256 ile 16 byte'lık AES-128 anahtarı türetir."""
    return HKDF(algorithm=hashes.SHA256(), length=AES_KEY_SIZE, salt=None, info=_INFO).derive(shared_secret)
