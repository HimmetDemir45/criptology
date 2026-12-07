import unittest

from classic.railfence import RailFence


class RailFenceTest(unittest.TestCase):
    def test_wikipedia_example(self):
        self.assertEqual(RailFence(3).encrypt("WEAREDISCOVERED"), "WECRERDSOEEAIVD")
        self.assertEqual(RailFence(3).decrypt("WECRERDSOEEAIVD"), "WEAREDISCOVERED")

    def test_two_rails(self):
        self.assertEqual(RailFence(2).encrypt("ABCDEF"), "ACEBDF")

    def test_roundtrip_with_spaces_and_turkish(self):
        text = "Güvenli Haberleşme: şifreli, ıslak ve İyi! 123"
        for rails in range(2, 9):
            for offset in (0, 1, 5):
                cipher = RailFence(rails, offset)
                self.assertEqual(cipher.decrypt(cipher.encrypt(text)), text)

    def test_short_text_and_empty(self):
        self.assertEqual(RailFence(5).encrypt("AB"), "AB")
        self.assertEqual(RailFence(3).decrypt(RailFence(3).encrypt("")), "")

    def test_diagram(self):
        self.assertEqual(
            RailFence(3).diagram("WEAREDISCOVERED").splitlines()[0],
            "W . . . E . . . C . . . R . .",
        )

    def test_invalid_rails(self):
        with self.assertRaises(ValueError):
            RailFence(1)

    def test_brute_force_finds_plaintext(self):
        ciphertext = RailFence(4, 2).encrypt("MEET ME AFTER THE PARTY")
        self.assertIn((4, 2, "MEET ME AFTER THE PARTY"), RailFence.brute_force(ciphertext))


if __name__ == "__main__":
    unittest.main()
