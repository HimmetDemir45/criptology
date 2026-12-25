import unittest

from classic import Polybius
from classic.base import TR_LOWER, TR_UPPER


class PolybiusTest(unittest.TestCase):
    def test_known_english_example(self):
        cipher = Polybius(alphabet="en")
        self.assertEqual(cipher.encrypt("Hello"), "23 15 31 31 34")
        self.assertEqual(cipher.decrypt("23 15 31 31 34"), "HELLO")

    def test_i_and_j_share_a_cell(self):
        cipher = Polybius(alphabet="en")
        self.assertEqual(cipher.encrypt("J"), cipher.encrypt("I"))

    def test_whole_turkish_alphabet(self):
        cipher = Polybius()
        self.assertEqual(cipher.decrypt(cipher.encrypt(TR_UPPER)), TR_UPPER)
        self.assertEqual(cipher.decrypt(cipher.encrypt(TR_LOWER)), TR_UPPER)

    def test_words_and_punctuation(self):
        cipher = Polybius("gizli")
        self.assertEqual(cipher.decrypt(cipher.encrypt("Yarın, saat 10 da ığdır!")), "YARIN SAAT DA IĞDIR")
        self.assertEqual(cipher.decrypt(cipher.encrypt("")), "")

    def test_key_changes_table(self):
        self.assertTrue(Polybius("ZEBRA", "en").letters.startswith("ZEBRACD"))
        self.assertEqual(len(Polybius("ZEBRA", "en").letters), 25)

    def test_invalid_codes(self):
        for code in ("56", "00", "7", "ab", "17", "111"):  # 56: Türkçe tablodaki boş hücre
            with self.assertRaises(ValueError):
                Polybius().decrypt(code)


if __name__ == "__main__":
    unittest.main()
