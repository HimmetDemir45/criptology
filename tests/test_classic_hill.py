import unittest

from classic import Hill
from classic.hill import determinant, inverse_mod


class HillTest(unittest.TestCase):
    def test_known_3x3_example(self):
        # Klasik örnek: anahtar GYBNQKURP, "ACT" -> "POH"
        cipher = Hill.from_text("GYBNQKURP", "en")
        self.assertEqual(cipher.key, [[6, 24, 1], [13, 16, 10], [20, 17, 15]])
        self.assertEqual(cipher.encrypt("ACT"), "POH")
        self.assertEqual(cipher.decrypt("POH"), "ACT")

    def test_known_2x2_example(self):
        # K = [[3,3],[2,5]]: "HELP" -> "HIAT"
        cipher = Hill([[3, 3], [2, 5]], "en")
        self.assertEqual(cipher.encrypt("help"), "HIAT")
        self.assertEqual(cipher.decrypt("HIAT"), "HELP")

    def test_inverse_times_key_is_identity(self):
        key = [[2, 4, 5], [9, 2, 1], [3, 17, 7]]
        inverse = inverse_mod(key, 29)
        product = [[sum(key[r][k] * inverse[k][c] for k in range(3)) % 29 for c in range(3)] for r in range(3)]
        self.assertEqual(product, [[1, 0, 0], [0, 1, 0], [0, 0, 1]])

    def test_roundtrip_turkish_with_padding(self):
        cipher = Hill([[3, 3], [2, 5]])
        encrypted = cipher.encrypt("Şifreli ığdır")  # 12 harf, dolgu yok
        self.assertEqual(cipher.decrypt(encrypted), "ŞİFRELİIĞDIR")
        self.assertEqual(cipher.decrypt(cipher.encrypt("abc")), "ABCZ")  # tek harf kalınca Z eklenir

    def test_determinant(self):
        self.assertEqual(determinant([[7]]), 7)
        self.assertEqual(determinant([[6, 24, 1], [13, 16, 10], [20, 17, 15]]), 441)

    def test_invalid_keys(self):
        with self.assertRaises(ValueError):
            Hill([[2, 4], [1, 3]], "en")   # det = 2, 26 ile aralarında asal değil
        with self.assertRaises(ValueError):
            Hill([[1, 2, 3], [4, 5, 6]])   # kare değil
        with self.assertRaises(ValueError):
            Hill.from_text("ABCDE", "en")  # 5 harf kare matris yapmaz
        with self.assertRaises(ValueError):
            Hill([[3, 3], [2, 5]], "en").decrypt("ABC")


if __name__ == "__main__":
    unittest.main()
