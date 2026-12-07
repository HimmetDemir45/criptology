"""Anahtar dağıtım yöntemlerinin ölçümü — Gürkan Kaya.

Her yöntem için N kez (varsayılan 10) şunlar ölçülür ve ortalaması alınır:
  1. Anahtar üretme süresi (ms): sunucunun anahtar çiftini / açık değerini üretmesi
     (`server_start`).
  2. Anahtar değişimi süresi (ms): istemcinin cevabı hazırlaması ve sunucunun
     AES anahtarını elde etmesi (`client_respond` + `server_finish`); ağ gecikmesi hariç.
  3. Ağa giden paket boyutu (byte): KX_SERVER + KX_CLIENT çerçevelerinin toplam boyutu
     (uzunluk alanları + JSON başlık + veri). TCP/IP başlıkları dahil değildir; Wireshark'ta
     görülen değer bunun üstüne paket başlıklarını da içerir.

Kullanım (reponun kök klasöründe):
    python -m benchmarks.measure_key_exchange
    python -m benchmarks.measure_key_exchange --runs 10 --output docs/olcum_sonuclari.md
"""

import argparse
import csv
import statistics
import time

from common.protocol import Message, MessageType, encode
from crypto.key_exchange import get_method

METHODS = ("rsa", "dh", "ecdh", "kyber")


def measure_once(name: str) -> dict:
    server, client = get_method(name), get_method(name)

    t0 = time.perf_counter()
    first = server.server_start()
    t1 = time.perf_counter()
    reply, client_key = client.client_respond(first)
    server_key = server.server_finish(reply)
    t2 = time.perf_counter()

    if client_key != server_key or len(client_key) != 16:
        raise RuntimeError(f"{name}: iki tarafta AES anahtarı aynı çıkmadı")

    server_frame = encode(Message(MessageType.KX_SERVER, {"method": name}, first))
    client_frame = encode(Message(MessageType.KX_CLIENT, {"method": name}, reply))
    return {
        "keygen_ms": (t1 - t0) * 1000,
        "exchange_ms": (t2 - t1) * 1000,
        "payload_bytes": len(first) + len(reply),
        "wire_bytes": len(server_frame) + len(client_frame),
    }


def measure(name: str, runs: int) -> dict:
    measure_once(name)  # ısınma: ilk çağrının import/önbellek maliyeti ölçüme girmesin
    samples = [measure_once(name) for _ in range(runs)]
    return {
        "method": name,
        "keygen_ms": statistics.mean(s["keygen_ms"] for s in samples),
        "exchange_ms": statistics.mean(s["exchange_ms"] for s in samples),
        "payload_bytes": samples[0]["payload_bytes"],
        "wire_bytes": samples[0]["wire_bytes"],
        "runs": runs,
    }


def markdown_table(results: list[dict]) -> str:
    lines = [
        "| Yöntem | Anahtar üretme (ms) | Anahtar değişimi (ms) | Ham veri (byte) | Ağa giden çerçeve (byte) |",
        "|--------|--------------------:|----------------------:|----------------:|-------------------------:|",
    ]
    for r in results:
        lines.append(
            f"| {r['method']} | {r['keygen_ms']:.3f} | {r['exchange_ms']:.3f} | "
            f"{r['payload_bytes']} | {r['wire_bytes']} |"
        )
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description="Anahtar dağıtım yöntemi ölçümleri")
    parser.add_argument("--runs", type=int, default=10, help="Her yöntem için ölçüm sayısı (varsayılan 10)")
    parser.add_argument("--output", help="Markdown tablosunun yazılacağı dosya")
    parser.add_argument("--csv", help="Sonuçların yazılacağı CSV dosyası")
    args = parser.parse_args()

    results = [measure(name, args.runs) for name in METHODS]
    table = markdown_table(results)
    print(f"Her yöntem için {args.runs} ölçümün ortalaması:\n")
    print(table)

    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(f"# Anahtar dağıtım ölçümleri ({args.runs} ölçümün ortalaması)\n\n{table}\n")
    if args.csv:
        with open(args.csv, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=list(results[0]))
            writer.writeheader()
            writer.writerows(results)


if __name__ == "__main__":
    main()
