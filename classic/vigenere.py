"""Vigenère şifresi — Yunus Özkan.

Caesar'ın her harfte farklı kaydırma kullanan hâlidir. Kaydırma miktarını anahtar
kelimenin harfleri belirler; anahtar metin boyunca tekrar eder:
    şifreleme: c_i = (p_i + k_(i mod m)) mod n
    çözme:     p_i = (c_i - k_(i mod m)) mod n
n alfabedeki harf sayısı, m anahtarın uzunluğudur.

    metin:    A T T A C K A T D A W N
    anahtar:  L E M O N L E M O N L E
    şifreli:  L X F O P V E F R N H R

Aynı harf farklı konumlarda farklı harflere dönüştüğü için basit frekans analizi
işe yaramaz; anahtar kısaysa Kasiski yöntemiyle uzunluğu bulunup kırılabilir.
Harf olmayan karakterler olduğu gibi kalır ve anahtarı ilerletmez.
"""

from classic.base import ClassicCipher, get_alphabet


class Vigenere(ClassicCipher):
    name = "vigenere"

    def __init__(self, key: str, alphabet: str = "tr"):
        self.upper, self.lower = get_alphabet(alphabet)
        self.shifts = []
        for ch in key:
            letters = self.upper if ch in self.upper else self.lower
            if ch not in letters:
                raise ValueError(f"Anahtar yalnızca '{alphabet}' alfabesinin harflerinden oluşmalı: {ch!r}")
            self.shifts.append(letters.index(ch))
        if not self.shifts:
            raise ValueError("Anahtar boş olamaz")

    def _shift(self, text: str, direction: int) -> str:
        result = []
        used = 0  # Şimdiye kadar işlenen harf sayısı: anahtarın hangi harfinde olduğumuzu verir
        for ch in text:
            letters = self.upper if ch in self.upper else self.lower
            if ch not in letters:
                result.append(ch)
                continue
            shift = direction * self.shifts[used % len(self.shifts)]
            result.append(letters[(letters.index(ch) + shift) % len(letters)])
            used += 1
        return "".join(result)

    def encrypt(self, text: str) -> str:
        return self._shift(text, 1)

    def decrypt(self, text: str) -> str:
        return self._shift(text, -1)
