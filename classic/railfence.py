"""Rail Fence (çit) şifresi — Gürkan Kaya.

Metin, `rails` satırlık bir çitin üzerinde aşağı-yukarı zikzak çizilerek yazılır;
şifreli metin satır satır okunarak elde edilir:

    rails=3, "WEAREDISCOVERED"
    W . . . E . . . C . . . R . .
    . E . R . D . S . O . E . E .
    . . A . . . I . . . V . . . D

    şifreli metin: WECRERDSOEEAIVD

Bu bir yer değiştirme (transposition) şifresidir: harfler değişmez, yalnızca yerleri
değişir. Boşluk ve noktalama dahil tüm karakterler yer değiştirir. `offset`, zikzağın
başlangıç konumunu kaydırır (isteğe bağlı ek anahtar).
"""

from classic.base import ClassicCipher


class RailFence(ClassicCipher):
    name = "railfence"

    def __init__(self, rails: int = 3, offset: int = 0):
        if rails < 2:
            raise ValueError("Satır (rail) sayısı en az 2 olmalı")
        self.rails = rails
        self.cycle = 2 * (rails - 1)
        self.offset = offset % self.cycle

    def _row(self, index: int) -> int:
        """Metindeki `index`. karakterin çitte hangi satıra düştüğü."""
        position = (index + self.offset) % self.cycle
        return position if position < self.rails else self.cycle - position

    def _order(self, length: int) -> list[int]:
        """Şifreli metindeki sıraya göre özgün karakter indekslerini döner."""
        return sorted(range(length), key=lambda i: (self._row(i), i))

    def encrypt(self, text: str) -> str:
        return "".join(text[i] for i in self._order(len(text)))

    def decrypt(self, text: str) -> str:
        result = [""] * len(text)
        for cipher_index, original_index in enumerate(self._order(len(text))):
            result[original_index] = text[cipher_index]
        return "".join(result)

    def diagram(self, text: str) -> str:
        """Metnin çit üzerindeki yerleşimini gösteren çizim (rapor/sunum için)."""
        grid = [["."] * len(text) for _ in range(self.rails)]
        for i, ch in enumerate(text):
            grid[self._row(i)][i] = ch
        return "\n".join(" ".join(row) for row in grid)

    @staticmethod
    def brute_force(ciphertext: str, max_rails: int = 10) -> list[tuple[int, int, str]]:
        """Kaba kuvvet: (rails, offset) çiftlerinin hepsini dener."""
        results = []
        for rails in range(2, min(max_rails, max(2, len(ciphertext))) + 1):
            for offset in range(2 * (rails - 1)):
                results.append((rails, offset, RailFence(rails, offset).decrypt(ciphertext)))
        return results
