"""Hill şifresi — Yunus Özkan.

Metin m harflik bloklara bölünür; her blok bir sütun vektörü sayılıp m x m'lik
anahtar matrisiyle çarpılır:
    şifreleme: C = K · P    (mod n)
    çözme:     P = K⁻¹ · C  (mod n)
n alfabedeki harf sayısıdır (Türkçe 29, İngilizce 26). K⁻¹'in var olması için
det(K) ile n aralarında asal olmalıdır. n = 29 asal olduğundan Türkçe alfabede
determinantı 29'un katı olmayan her matris kullanılabilir.

Ters matris: K⁻¹ = det(K)⁻¹ · ek(K)  (mod n);  ek(K) = kofaktör matrisinin devriği.

Harf olmayan karakterler atılır ve çıktı büyük harftir. Son blok eksik kalırsa dolgu
harfiyle tamamlanır (İngilizce X, Türkçe Z); çözülen metnin sonunda bu harfler görünür.
"""

from math import gcd

from classic.base import ClassicCipher, get_alphabet

Matrix = list[list[int]]


def _minor(matrix: Matrix, row: int, col: int) -> Matrix:
    """Verilen satır ve sütun silindikten sonra kalan matris."""
    return [r[:col] + r[col + 1:] for i, r in enumerate(matrix) if i != row]


def determinant(matrix: Matrix) -> int:
    """İlk satıra göre kofaktör açılımı."""
    if not matrix:
        return 1  # 0x0 matris: 1x1 matrisin kofaktörü için gerekli
    return sum((-1) ** c * matrix[0][c] * determinant(_minor(matrix, 0, c)) for c in range(len(matrix)))


def inverse_mod(matrix: Matrix, n: int) -> Matrix:
    size = len(matrix)
    det = determinant(matrix) % n
    if gcd(det, n) != 1:
        raise ValueError(f"Anahtar matrisinin tersi yok: determinant {det}, {n} ile aralarında asal olmalı")
    det_inverse = pow(det, -1, n)
    # [r][c] için (c, r) kofaktörü alınır: devrik burada yapılmış olur
    return [
        [det_inverse * (-1) ** (r + c) * determinant(_minor(matrix, c, r)) % n for c in range(size)]
        for r in range(size)
    ]


class Hill(ClassicCipher):
    name = "hill"

    def __init__(self, key: Matrix, alphabet: str = "tr"):
        self.upper, self.lower = get_alphabet(alphabet)
        self.size = len(key)
        if self.size == 0 or any(len(row) != self.size for row in key):
            raise ValueError("Anahtar kare matris olmalı")
        n = len(self.upper)
        self.key = [[value % n for value in row] for row in key]
        self.key_inverse = inverse_mod(self.key, n)
        self.filler = "X" if "X" in self.upper else "Z"  # Türk alfabesinde X yok

    @classmethod
    def from_text(cls, key: str, alphabet: str = "tr") -> "Hill":
        """Anahtar kelimeden matris kurar (satır satır). Uzunluk 4, 9, 16... olmalı."""
        upper, lower = get_alphabet(alphabet)
        numbers = [upper.index(ch) if ch in upper else lower.index(ch) for ch in key if ch in upper + lower]
        size = round(len(numbers) ** 0.5)
        if len(numbers) != len(key) or size * size != len(numbers):
            raise ValueError("Anahtar kelime yalnızca harflerden oluşmalı ve uzunluğu tam kare olmalı (4, 9, 16...)")
        return cls([numbers[i:i + size] for i in range(0, len(numbers), size)], alphabet)

    def _numbers(self, text: str) -> list[int]:
        return [self.upper.index(ch) if ch in self.upper else self.lower.index(ch)
                for ch in text if ch in self.upper or ch in self.lower]

    def _multiply(self, matrix: Matrix, numbers: list[int]) -> str:
        n = len(self.upper)
        result = []
        for i in range(0, len(numbers), self.size):
            block = numbers[i:i + self.size]
            for row in matrix:
                result.append(self.upper[sum(k * p for k, p in zip(row, block)) % n])
        return "".join(result)

    def encrypt(self, text: str) -> str:
        numbers = self._numbers(text)
        while len(numbers) % self.size:
            numbers.append(self.upper.index(self.filler))
        return self._multiply(self.key, numbers)

    def decrypt(self, text: str) -> str:
        numbers = self._numbers(text)
        if len(numbers) % self.size:
            raise ValueError(f"Şifreli metnin harf sayısı {self.size} sayısının katı olmalı")
        return self._multiply(self.key_inverse, numbers)
