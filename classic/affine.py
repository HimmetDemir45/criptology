"""Affine şifresi — Gürkan Kaya.

Her harf (x, alfabedeki sırası) şu formülle şifrelenir:
    şifreleme: c = (a·x + b) mod n
    çözme:     p = a⁻¹·(c - b) mod n
n alfabedeki harf sayısıdır (Türkçe 29, İngilizce 26). Çözmenin mümkün olması için
`a` ile n aralarında asal olmalıdır (a⁻¹ mod n var olmalı). Harf olmayan karakterler
ve büyük/küçük harf durumu korunur. a = 1 ise şifre Caesar'a dönüşür.
"""

from math import gcd

from classic.base import ClassicCipher, get_alphabet


class Affine(ClassicCipher):
    name = "affine"

    def __init__(self, a: int = 5, b: int = 8, alphabet: str = "tr"):
        self.upper, self.lower = get_alphabet(alphabet)
        n = len(self.upper)
        if gcd(a, n) != 1:
            valid = [x for x in range(1, n) if gcd(x, n) == 1]
            raise ValueError(f"a={a}, {n} ile aralarında asal olmalı (geçerli değerler: {valid})")
        self.a = a % n
        self.b = b % n
        self.a_inverse = pow(self.a, -1, n)

    def _map(self, text: str, func) -> str:
        result = []
        for ch in text:
            if ch in self.upper:
                result.append(self.upper[func(self.upper.index(ch))])
            elif ch in self.lower:
                result.append(self.lower[func(self.lower.index(ch))])
            else:
                result.append(ch)
        return "".join(result)

    def encrypt(self, text: str) -> str:
        n = len(self.upper)
        return self._map(text, lambda x: (self.a * x + self.b) % n)

    def decrypt(self, text: str) -> str:
        n = len(self.upper)
        return self._map(text, lambda y: (self.a_inverse * (y - self.b)) % n)

    @staticmethod
    def brute_force(ciphertext: str, alphabet: str = "tr") -> list[tuple[int, int, str]]:
        """Kaba kuvvet: geçerli tüm (a, b) çiftlerini dener. Anahtar uzayı φ(n)·n kadardır
        (n=29 için 28·29 = 812; n=26 için 12·26 = 312)."""
        n = len(get_alphabet(alphabet)[0])
        return [
            (a, b, Affine(a, b, alphabet).decrypt(ciphertext))
            for a in range(1, n) if gcd(a, n) == 1
            for b in range(n)
        ]
