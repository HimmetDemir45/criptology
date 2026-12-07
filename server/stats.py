"""Sunucunun kaydettiği anahtar değişimi ölçümlerini özetler.

İki bilgisayarlı kurulumda her yöntemle 10 kez bağlanıldıktan sonra:
    python -m server.stats server_kx_olcumleri.csv
    python -m server.stats server_kx_olcumleri.csv --last 10 --output docs/olcum_iki_bilgisayar.md

Her yöntem için son N ölçümün ortalamasını Markdown tablosu olarak verir.
Buradaki "anahtar değişimi" süresi ağ gidiş-dönüşünü de içerir; tek bilgisayarda
alınan benchmarks/measure_key_exchange ölçümünden bu yüzden büyüktür.
"""

from __future__ import annotations

import argparse
import csv
import statistics
from collections import defaultdict

METHOD_ORDER = ("rsa", "dh", "ecdh", "kyber")


def load(path: str) -> dict[str, list[dict]]:
    by_method: dict[str, list[dict]] = defaultdict(list)
    with open(path, newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            by_method[row["method"]].append(row)
    return by_method


def summarize(by_method: dict[str, list[dict]], last: int | None = None) -> list[dict]:
    order = [m for m in METHOD_ORDER if m in by_method] + sorted(set(by_method) - set(METHOD_ORDER))
    results = []
    for method in order:
        rows = by_method[method][-last:] if last else by_method[method]
        results.append({
            "method": method,
            "n": len(rows),
            "keygen_ms": statistics.mean(float(r["keygen_ms"]) for r in rows),
            "exchange_ms": statistics.mean(float(r["exchange_ms"]) for r in rows),
            "bytes_total": rows[-1]["bytes_total"],
        })
    return results


def markdown_table(results: list[dict]) -> str:
    lines = [
        "| Yöntem | Ölçüm | Anahtar üretme (ms) | Anahtar değişimi, ağ dahil (ms) | Ağa giden çerçeve (byte) |",
        "|--------|------:|--------------------:|--------------------------------:|-------------------------:|",
    ]
    for r in results:
        lines.append(
            f"| {r['method']} | {r['n']} | {r['keygen_ms']:.3f} | {r['exchange_ms']:.3f} | {r['bytes_total']} |"
        )
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description="Sunucu ölçümlerinin özeti")
    parser.add_argument("csv_file")
    parser.add_argument("--last", type=int, help="Her yöntem için yalnızca son N ölçümü kullan")
    parser.add_argument("--output", help="Tablonun yazılacağı Markdown dosyası")
    args = parser.parse_args()

    table = markdown_table(summarize(load(args.csv_file), args.last))
    print(table)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(f"# Anahtar dağıtım ölçümleri (iki bilgisayar, ağ dahil)\n\n{table}\n")


if __name__ == "__main__":
    main()
