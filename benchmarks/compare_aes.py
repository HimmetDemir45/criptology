"""Manuel AES ile kütüphaneli AES'in karşılaştırılması — Yunus Özkan.

Aynı anahtar, IV ve düz metin iki gerçeklemeye verilir; çıktılar byte byte karşılaştırılır
ve şifreleme/çözme süreleri ölçülür. Padding, çalışma modu ve IV'nin çıktıya etkisi de
örneklerle gösterilir. Sonuçların yorumu docs/manuel_aes.md dosyasındadır.

Kullanım (reponun kök klasöründe):
    python -m benchmarks.compare_aes
    python -m benchmarks.compare_aes --runs 10
"""

import argparse
import os
import statistics
import time

from crypto.aes_lib import LibraryAES
from crypto.aes_manual import ManualAES, pkcs7_pad
from crypto.aes_manual.core import encrypt_block, expand_key

# Örnekler her çalıştırmada aynı çıksın diye sabit; gerçek kullanımda ikisi de rastgeledir.
KEY = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
IV = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
SIZES = (16, 1024, 4096, 65536)


def ecb(plaintext: bytes) -> bytes:
    """Yalnızca CBC ile farkı göstermek için; projede ECB kullanılmaz."""
    round_keys = expand_key(KEY)
    return b"".join(encrypt_block(plaintext[i:i + 16], round_keys) for i in range(0, len(plaintext), 16))


def mean_ms(func, argument: bytes, runs: int) -> float:
    func(argument)  # ısınma
    samples = []
    for _ in range(runs):
        started = time.perf_counter()
        func(argument)
        samples.append((time.perf_counter() - started) * 1000)
    return statistics.mean(samples)


def compare(size: int, runs: int) -> dict:
    manual, library = ManualAES(KEY), LibraryAES(KEY)
    plaintext = os.urandom(size)
    library_output = library.encrypt(plaintext)
    # LibraryAES IV'yi kendi üretir; aynı IV'yi manuele vermek için çıktının ilk 16 byte'ı alınır
    manual_output = manual.encrypt(plaintext, iv=library_output[:16])
    return {
        "size": size,
        "output_size": len(manual_output),
        "same": manual_output == library_output and library.decrypt(manual_output) == plaintext,
        "manual_encrypt": mean_ms(manual.encrypt, plaintext, runs),
        "library_encrypt": mean_ms(library.encrypt, plaintext, runs),
        "manual_decrypt": mean_ms(manual.decrypt, manual_output, runs),
        "library_decrypt": mean_ms(library.decrypt, library_output, runs),
    }


def markdown_table(results: list[dict]) -> str:
    lines = [
        "| Düz metin (byte) | Çıktı (byte) | Çıktılar aynı mı? | Manuel şifreleme (ms) "
        "| Kütüphane şifreleme (ms) | Manuel çözme (ms) | Kütüphane çözme (ms) |",
        "|---:|---:|:---:|---:|---:|---:|---:|",
    ]
    for r in results:
        lines.append(
            f"| {r['size']} | {r['output_size']} | {'evet' if r['same'] else 'HAYIR'} "
            f"| {r['manual_encrypt']:.3f} | {r['library_encrypt']:.3f} "
            f"| {r['manual_decrypt']:.3f} | {r['library_decrypt']:.3f} |"
        )
    return "\n".join(lines)


def print_examples() -> None:
    manual, library = ManualAES(KEY), LibraryAES(KEY)

    print("1) IV: aynı metin ('merhaba') iki kez şifrelenince çıktı değişir")
    for cipher in (manual, library):
        for _ in range(2):
            print(f"   {cipher.name:<11} {cipher.encrypt(b'merhaba').hex()}")
    print(f"   Sabit IV ile manuel: {manual.encrypt(b'merhaba', IV).hex()}\n")

    print("2) Padding (PKCS#7): dolgulu metnin uzunluğu")
    for size in (0, 7, 15, 16, 17):
        padded = pkcs7_pad(b"A" * size)
        print(f"   {size:>2} byte -> {len(padded)} byte (eklenen: {padded[-1]} tane {padded[-1]:02x})")

    print("\n3) Çalışma modu: birbirinin aynı iki blok")
    blocks = b"AYNI BLOK 16BYTE" * 2
    print(f"   ECB: {ecb(blocks).hex(' ', 16)}")
    print(f"   CBC: {manual.encrypt(blocks, IV)[16:48].hex(' ', 16)}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Manuel ve kütüphaneli AES karşılaştırması")
    parser.add_argument("--runs", type=int, default=10, help="Her süre için ölçüm sayısı (varsayılan 10)")
    args = parser.parse_args()
    if args.runs < 1:
        parser.error("--runs en az 1 olmalı")

    print_examples()
    print(f"\n4) Aynı anahtar ve IV ile çıktı ve süre ({args.runs} ölçümün ortalaması)\n")
    print(markdown_table([compare(size, args.runs) for size in SIZES]))


if __name__ == "__main__":
    main()
