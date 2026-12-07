"""Anahtar dağıtım yöntemlerinin kaydı.

Yeni bir yöntem eklemek için:
1. Bu klasöre ör. `rsa_kx.py` dosyası ekle.
2. KeyExchange'den türeyen sınıfı yaz ve `@register` ile işaretle.
3. Modül adını aşağıdaki _MODULES listesine ekle.

Sunucu ve istemci yöntemi `get_method("rsa")` gibi adıyla oluşturur.

Bir yöntemin ihtiyaç duyduğu kütüphane kurulu değilse (ör. Kyber için kyber-py)
o yöntem atlanır ve unavailable_methods() içinde nedeniyle listelenir; diğer
yöntemler ve güvensiz mod çalışmaya devam eder.
"""

from __future__ import annotations

import importlib

from crypto.key_exchange.base import KeyExchange

_REGISTRY: dict[str, type[KeyExchange]] = {}
_UNAVAILABLE: dict[str, str] = {}
_MODULES = ("rsa_kx", "dh_kx", "ecdh_kx", "kyber_kx")


def register(cls: type[KeyExchange]) -> type[KeyExchange]:
    if not cls.name:
        raise ValueError(f"{cls.__name__} için 'name' tanımlanmalı")
    _REGISTRY[cls.name] = cls
    _UNAVAILABLE.pop(cls.name, None)
    return cls


def available_methods() -> list[str]:
    return sorted(_REGISTRY)


def unavailable_methods() -> dict[str, str]:
    """Kütüphanesi eksik olduğu için yüklenemeyen yöntemler: {ad: neden}."""
    return dict(_UNAVAILABLE)


def get_method(name: str) -> KeyExchange:
    if name in _REGISTRY:
        return _REGISTRY[name]()
    if name in _UNAVAILABLE:
        raise KeyError(f"'{name}' yöntemi kullanılamıyor: {_UNAVAILABLE[name]}")
    available = ", ".join(available_methods()) or "henüz yok"
    raise KeyError(f"Bilinmeyen anahtar dağıtım yöntemi: '{name}' (mevcut: {available})")


def _load_builtin_methods(modules: tuple[str, ...] = _MODULES) -> None:
    for module in modules:
        full_name = f"{__name__}.{module}"
        try:
            importlib.import_module(full_name)
        except ModuleNotFoundError as exc:
            if exc.name == full_name:
                continue  # Dosya henüz eklenmemiş
            # Dosya var ama kullandığı kütüphane kurulu değil: yöntemi atla, nedenini sakla.
            method = module.removesuffix("_kx")
            _UNAVAILABLE[method] = f"'{exc.name}' kurulu değil (pip install -r requirements.txt)"


_load_builtin_methods()

__all__ = ["KeyExchange", "register", "available_methods", "unavailable_methods", "get_method"]
