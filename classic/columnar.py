"""Columnar Transposition (sütunlu yer değiştirme) şifresi — Gürkan Kaya.

Metin, anahtar kelimenin harf sayısı kadar sütunlu bir tabloya satır satır yazılır.
Sütunlar, anahtar kelimedeki harflerin alfabetik sırasına göre (aynı harflerde soldaki
önce) okunur:

    anahtar: ZEBRAS      sütun okuma sırası: A(5) B(3) E(2) R(4) S(6) Z(1)
    W E A R E D
    I S C O V E          şifreli metin: sütunlar A, B, E, R, S, Z sırasıyla alt alta okunur
    R E D F L E
    E A T O N C
    E

Tablo `X` gibi dolgu harfleri eklenmeden, son satır eksik bırakılarak kullanılır; bu
yüzden çözme sonucunda ek karakter çıkmaz. Boşluk ve noktalama dahil tüm karakterler
yer değiştirir.
"""

from classic.base import ClassicCipher, get_alphabet


class ColumnarTransposition(ClassicCipher):
    name = "columnar"

    def __init__(self, keyword: str = "ANAHTAR", alphabet: str = "tr"):
        upper, lower = get_alphabet(alphabet)
        if not keyword:
            raise ValueError("Anahtar kelime boş olamaz")
        ranks = []
        for ch in keyword:
            if ch in upper:
                ranks.append(upper.index(ch))
            elif ch in lower:
                ranks.append(lower.index(ch))
            else:
                raise ValueError(f"Anahtar kelimede alfabe dışı karakter var: {ch!r}")
        self.keyword = keyword
        # Sütunların okunma sırası: önce harfin alfabedeki yeri, eşitse soldaki sütun.
        self.order = sorted(range(len(ranks)), key=lambda col: (ranks[col], col))

    def _column_lengths(self, length: int) -> list[int]:
        width = len(self.order)
        full, extra = divmod(length, width)
        return [full + (1 if col < extra else 0) for col in range(width)]

    def encrypt(self, text: str) -> str:
        width = len(self.order)
        return "".join(text[col::width] for col in self.order)

    def decrypt(self, text: str) -> str:
        width = len(self.order)
        lengths = self._column_lengths(len(text))
        columns: dict[int, str] = {}
        position = 0
        for col in self.order:
            columns[col] = text[position:position + lengths[col]]
            position += lengths[col]
        result = []
        for row in range(max(lengths)):
            for col in range(width):
                if row < len(columns[col]):
                    result.append(columns[col][row])
        return "".join(result)

    def grid(self, text: str) -> str:
        """Metnin tablodaki yerleşimini gösteren çizim (rapor/sunum için)."""
        width = len(self.order)
        header = " ".join(self.keyword.upper())
        rows = [" ".join(text[i:i + width]) for i in range(0, len(text), width)]
        return "\n".join([header, *rows])
