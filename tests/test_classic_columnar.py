import unittest

from classic.columnar import ColumnarTransposition


class ColumnarTest(unittest.TestCase):
    def test_simple_example(self):
        # "BA" anahtarında A sütunu (2., 4., 6. harf) önce okunur.
        self.assertEqual(ColumnarTransposition("BA", "en").encrypt("ABCDEF"), "BDFACE")
        self.assertEqual(ColumnarTransposition("BA", "en").decrypt("BDFACE"), "ABCDEF")

    def test_zebras_example(self):
        cipher = ColumnarTransposition("ZEBRAS", "en")
        encrypted = cipher.encrypt("WEAREDISCOVEREDFLEEATONCE")
        self.assertEqual(encrypted, "EVLNACDTESEAROFODEECWIREE")
        self.assertEqual(cipher.decrypt(encrypted), "WEAREDISCOVEREDFLEEATONCE")

    def test_repeated_letters_use_left_column_first(self):
        # "AA": iki sütun da aynı harf; soldaki önce okunur.
        self.assertEqual(ColumnarTransposition("AA", "en").encrypt("ABCD"), "ACBD")

    def test_roundtrip_all_lengths(self):
        cipher = ColumnarTransposition("Kriptoloji")
        text = "Güvenli Haberleşme: şifreli, ıslak ve İyi! 123 ğüşiöç"
        for n in range(len(text) + 1):
            self.assertEqual(cipher.decrypt(cipher.encrypt(text[:n])), text[:n])

    def test_turkish_keyword_order(self):
        # Türk alfabesinde Ç, C'den sonra gelir: CÇB -> sütun okuma sırası B, C, Ç
        self.assertEqual(ColumnarTransposition("CÇB").encrypt("123"), "312")
        self.assertEqual(ColumnarTransposition("CÇB").encrypt("abc"), "cab")

    def test_invalid_keyword(self):
        with self.assertRaises(ValueError):
            ColumnarTransposition("")
        with self.assertRaises(ValueError):
            ColumnarTransposition("a b")


if __name__ == "__main__":
    unittest.main()
