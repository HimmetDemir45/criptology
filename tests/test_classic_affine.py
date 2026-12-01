import unittest

from classic.affine import Affine


class AffineTest(unittest.TestCase):
    def test_known_english_example(self):
        # a=5, b=8: "AFFINE CIPHER" -> "IHHWVC SWFRCP" (klasik ders örneği)
        self.assertEqual(Affine(5, 8, "en").encrypt("AFFINE CIPHER"), "IHHWVC SWFRCP")
        self.assertEqual(Affine(5, 8, "en").decrypt("IHHWVC SWFRCP"), "AFFINE CIPHER")

    def test_roundtrip_turkish(self):
        text = "Kriptoloji dersi, Of Teknoloji Fakültesi! 2026 ığşçöüĞİ"
        for a in (1, 2, 3, 5, 28):
            for b in (0, 7, 40):
                cipher = Affine(a, b)
                self.assertEqual(cipher.decrypt(cipher.encrypt(text)), text)

    def test_a_one_is_caesar(self):
        from classic import Caesar
        self.assertEqual(Affine(1, 3, "en").encrypt("Hello"), Caesar(3, "en").encrypt("Hello"))

    def test_invalid_a(self):
        with self.assertRaises(ValueError):
            Affine(2, 3, "en")   # gcd(2, 26) != 1
        with self.assertRaises(ValueError):
            Affine(29, 3, "tr")  # a = 0 (mod 29)

    def test_brute_force_finds_plaintext(self):
        ciphertext = Affine(7, 11, "en").encrypt("Attack at dawn")
        results = Affine.brute_force(ciphertext, "en")
        self.assertEqual(len(results), 12 * 26)
        self.assertIn((7, 11, "Attack at dawn"), results)


if __name__ == "__main__":
    unittest.main()
