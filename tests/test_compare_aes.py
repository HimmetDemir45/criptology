import unittest

from benchmarks.compare_aes import IV, KEY, compare, ecb
from crypto.aes_manual import ManualAES


class CompareAesTest(unittest.TestCase):
    def test_outputs_are_identical(self):
        for size in (0, 15, 16, 17, 1000):
            result = compare(size, runs=1)
            self.assertTrue(result["same"])
            # IV (16) + bir sonraki 16 katına tamamlanmış metin
            self.assertEqual(result["output_size"], 16 + (size // 16 + 1) * 16)

    def test_ecb_repeats_blocks_but_cbc_does_not(self):
        blocks = b"AYNI BLOK 16BYTE" * 2
        ecb_out, cbc_out = ecb(blocks), ManualAES(KEY).encrypt(blocks, IV)[16:]
        self.assertEqual(ecb_out[:16], ecb_out[16:32])
        self.assertNotEqual(cbc_out[:16], cbc_out[16:32])


if __name__ == "__main__":
    unittest.main()
