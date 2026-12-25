import unittest

from classic import Caesar, Vigenere


class VigenereTest(unittest.TestCase):
    def test_known_english_example(self):
        # Klasik ders örneği: anahtar LEMON
        cipher = Vigenere("LEMON", "en")
        self.assertEqual(cipher.encrypt("ATTACKATDAWN"), "LXFOPVEFRNHR")
        self.assertEqual(cipher.decrypt("LXFOPVEFRNHR"), "ATTACKATDAWN")

    def test_roundtrip_turkish(self):
        text = "Kriptoloji dersi, Of Teknoloji Fakültesi! 2026 ığşçöüĞİ"
        for key in ("a", "Gizli", "ŞİFREığ"):
            cipher = Vigenere(key)
            self.assertEqual(cipher.decrypt(cipher.encrypt(text)), text)

    def test_non_letters_do_not_advance_key(self):
        self.assertEqual(Vigenere("LEMON", "en").encrypt("Attack, at dawn!"), "Lxfopv, ef rnhr!")

    def test_single_letter_key_is_caesar(self):
        self.assertEqual(Vigenere("D", "en").encrypt("Hello"), Caesar(3, "en").encrypt("Hello"))

    def test_invalid_key(self):
        for key in ("", "iki kelime", "anahtar1"):
            with self.assertRaises(ValueError):
                Vigenere(key)


if __name__ == "__main__":
    unittest.main()
