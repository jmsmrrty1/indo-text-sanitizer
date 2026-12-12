"""Synthetic benchmark measuring PII detection F1-score and throughput.

All numbers in this script are generated synthetically and do not represent real individuals.
"""

from __future__ import annotations

import sys
import time
from dataclasses import dataclass
from pathlib import Path

# Allow running directly as `python benchmarks/run_benchmark.py` without editable install.
_ROOT = Path(__file__).resolve().parent.parent
_SRC = _ROOT / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

from indo_sanitizer import EntityType, Redactor, Sanitizer  # noqa: E402


@dataclass
class Sample:
    text: str
    expected: list[tuple[EntityType, str]]


def build_synthetic_dataset() -> list[Sample]:
    """Create diverse synthetic Indonesian CS/academic messages with ground-truth PII."""
    return [
        Sample(
            "Halo min, sy mau cek status pendaftaran NIK 3273011508990001 krn blm masuk.",
            [(EntityType.NIK, "3273011508990001")],
        ),
        Sample(
            "Tlg hub saya di +62 812-9876-5432 atau email rina.putri@kampus.ac.id ya!",
            [(EntityType.PHONE, "+62 812-9876-5432"), (EntityType.EMAIL, "rina.putri@kampus.ac.id")],
        ),
        Sample(
            "NPWP toko sy 12.345.678.9-012.345 dan no hp 081345678901 utk invoice.",
            [(EntityType.NPWP, "12.345.678.9-012.345"), (EntityType.PHONE, "081345678901")],
        ),
        Sample(
            "Kurir bawa motor plat B 4321 XYZ, resi 9999999999999999 sdh dikirim.",
            [(EntityType.PLATE, "B 4321 XYZ")],  # 9999999999999999 must NOT be flagged as NIK
        ),
        Sample(
            "Pembayaran pakai kartu 4532-0151-1283-0366 gagal terus bgt skrg.",
            [(EntityType.BANK_CARD, "4532-0151-1283-0366")],
        ),
        Sample(
            "KTP ibu 3174025803750003 dan telp kantor (021) 555-0199 utk data darurat.",
            [(EntityType.NIK, "3174025803750003"), (EntityType.PHONE, "(021) 555-0199")],
        ),
        Sample(
            "Gpp kak, sy msh di jalan2 sm teman2, nanti sy kabari lagi.",
            [],  # Negative sample: slang only, no PII
        ),
    ]


def evaluate() -> None:
    dataset = build_synthetic_dataset()
    redactor = Redactor()
    sanitizer = Sanitizer()

    stats: dict[EntityType, dict[str, int]] = {
        et: {"tp": 0, "fp": 0, "fn": 0} for et in EntityType
    }

    for sample in dataset:
        predicted = {(s.entity_type, s.text) for s in redactor.detect(sample.text)}
        expected = set(sample.expected)

        for et, val in predicted & expected:
            stats[et]["tp"] += 1
        for et, val in predicted - expected:
            stats[et]["fp"] += 1
        for et, val in expected - predicted:
            stats[et]["fn"] += 1

    print("Entity      | TP | FP | FN | Precision | Recall | F1")
    print("-" * 56)
    total_tp = total_fp = total_fn = 0
    for et in EntityType:
        tp, fp, fn = stats[et]["tp"], stats[et]["fp"], stats[et]["fn"]
        total_tp += tp
        total_fp += fp
        total_fn += fn
        prec = tp / (tp + fp) if (tp + fp) else 1.0
        rec = tp / (tp + fn) if (tp + fn) else 1.0
        f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0
        print(f"{et.value:<11} | {tp:2d} | {fp:2d} | {fn:2d} | {prec:9.2f} | {rec:6.2f} | {f1:.2f}")

    overall_p = total_tp / (total_tp + total_fp) if (total_tp + total_fp) else 1.0
    overall_r = total_tp / (total_tp + total_fn) if (total_tp + total_fn) else 1.0
    overall_f1 = (
        2 * overall_p * overall_r / (overall_p + overall_r) if (overall_p + overall_r) else 0.0
    )
    print("-" * 56)
    print(f"OVERALL     | {total_tp:2d} | {total_fp:2d} | {total_fn:2d} | {overall_p:9.2f} | {overall_r:6.2f} | {overall_f1:.2f}")

    # Throughput benchmark over 1,000 iterations
    rounds = 1000
    t0 = time.perf_counter()
    for _ in range(rounds):
        for sample in dataset:
            sanitizer.sanitize(sample.text)
    elapsed = time.perf_counter() - t0
    total_docs = rounds * len(dataset)
    print(
        f"\nThroughput: {total_docs / elapsed:,.0f} docs/sec "
        f"({(elapsed / total_docs) * 1000:.3f} ms/doc)"
    )


if __name__ == "__main__":
    evaluate()
