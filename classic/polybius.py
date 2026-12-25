"""Polybius karesi — Yunus Özkan.

Harfler bir tabloya yerleştirilir ve her harf (satır, sütun) numarasıyla gösterilir.
İngilizce alfabede tablo 5x5'tir ve I ile J aynı hücrededir. Türk alfabesinde 29 harf
olduğu için 5x6'lık tablo kullanılır (son hücre boş kalır).

        1 2 3 4 5
      1 A B C D E
      2 F G H I K        HELLO -> 23 15 31 31 34
      3 L M N O P
      4 Q R S T U
      5 V W X Y Z

Anahtar verilirse önce anahtarın harfleri, sonra alfabenin kalanı yazılır. Anahtarsız
tablo herkesçe bilindiği için gizlilik sağlamaz, yalnızca bir kodlamadır.
Harfler arasına boşluk, kelimeler arasına " / " konur; diğer karakterler atılır.
"""

from classic.base import ClassicCipher, get_alphabet


class Polybius(ClassicCipher):
    name = "polybius"

    def __init__(self, key: str = "", alphabet: str = "tr"):
        self.upper, self.lower = get_alphabet(alphabet)
        self.merge_j = alphabet == "en"
        self.columns = 5 if self.merge_j else 6
        self.letters = "".join(dict.fromkeys(self._normalize(key + self.upper)))  # tekrarları atar

    def _normalize(self, text: str) -> str:
        """Alfabedeki harfleri büyük harfe çevirir, diğerlerini atar."""
        result = "".join(
            ch if ch in self.upper else self.upper[self.lower.index(ch)]
            for ch in text if ch in self.upper or ch in self.lower
        )
        return result.replace("J", "I") if self.merge_j else result

    def table(self) -> str:
        rows = [self.letters[i:i + self.columns] for i in range(0, len(self.letters), self.columns)]
        lines = ["  " + " ".join(str(c + 1) for c in range(self.columns))]
        lines += [f"{r + 1} " + " ".join(row) for r, row in enumerate(rows)]
        return "\n".join(lines)

    def _encode(self, letter: str) -> str:
        row, column = divmod(self.letters.index(letter), self.columns)
        return f"{row + 1}{column + 1}"

    def _decode(self, code: str) -> str:
        if len(code) == 2 and code.isascii() and code.isdigit():
            row, column = int(code[0]) - 1, int(code[1]) - 1
            index = row * self.columns + column
            if row >= 0 and 0 <= column < self.columns and index < len(self.letters):
                return self.letters[index]
        raise ValueError(f"Geçersiz Polybius kodu: {code!r}")

    def encrypt(self, text: str) -> str:
        words = [self._normalize(word) for word in text.split()]
        return " / ".join(" ".join(self._encode(ch) for ch in word) for word in words if word)

    def decrypt(self, text: str) -> str:
        return " ".join("".join(self._decode(code) for code in word.split()) for word in text.split("/"))
