"""Synthetic regression benchmark measuring PII detection F1 and throughput.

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
    """Create synthetic Indonesian messages including adversarial formats and negatives."""
    return [
        Sample(
            "Halo min, sy mau cek status pendaftaran NIK 3273011508990001 krn blm masuk.",
            [(EntityType.NIK, "3273011508990001")],
        ),
        Sample(
            "NIK berformat 3273 0115 0899 0001 dan zero-width 3273\u200b0115\u200c08990002.",
            [
                (EntityType.NIK, "3273 0115 0899 0001"),
                (EntityType.NIK, "3273\u200b0115\u200c08990002"),
            ],
        ),
        Sample(
            "Tlg hub saya di +62 (812) 9876-5432 atau email rina.putri@kampus.ac.id ya!",
            [
                (EntityType.PHONE, "+62 (812) 9876-5432"),
                (EntityType.EMAIL, "rina.putri@kampus.ac.id"),
            ],
        ),
        Sample(
            "NPWP toko sy 12.345.678.9-012.345 dan no hp 081345678901 utk invoice.",
            [(EntityType.NPWP, "12.345.678.9-012.345"), (EntityType.PHONE, "081345678901")],
        ),
        Sample(
            "Kurir bawa motor plat b 4321 xyz, resi 9999999999999999, 17 digit 32730115089900019.",
            [(EntityType.PLATE, "b 4321 xyz")],
        ),
        Sample(
            "Pembayaran pakai kartu 4532-0151-1283-0366 gagal terus bgt skrg.",
            [(EntityType.BANK_CARD, "4532-0151-1283-0366")],
        ),
        Sample(
            "KTP ibu 3174025803750003, telp Yogya 0274-555019, Malang 0341-5550199.",
            [
                (EntityType.NIK, "3174025803750003"),
                (EntityType.PHONE, "0274-555019"),
                (EntityType.PHONE, "0341-5550199"),
            ],
        ),
        Sample(
            "Nama Budi Santoso, Jl. Merdeka No. 10 Jakarta, "
            "rek BCA 1234567890, BPJS 0001234567890",
            [
                (EntityType.PERSON, "Budi Santoso"),
                (EntityType.ADDRESS, "Jl. Merdeka No. 10 Jakarta"),
                (EntityType.BANK_ACCOUNT, "1234567890"),
                (EntityType.BPJS, "0001234567890"),
            ],
        ),
        Sample(
            "Alamat: Jl. Merdeka No. 10, RT 01/RW 02, Jakarta Selatan, HP 081234567890",
            [
                (EntityType.ADDRESS, "Jl. Merdeka No. 10, RT 01/RW 02, Jakarta Selatan"),
                (EntityType.PHONE, "081234567890"),
            ],
        ),
        Sample(
            "Dr. Budi lari 5 km, resi ORD08123456789, plat palsu OK 123 GO, A 1 B. "
            "Saya tidak punya NPWP. Nomor resi 123456789012345.",
            [],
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

        for et, _ in predicted & expected:
            stats[et]["tp"] += 1
        for et, _ in predicted - expected:
            stats[et]["fp"] += 1
        for et, _ in expected - predicted:
            stats[et]["fn"] += 1

    print("Entity       | TP | FP | FN | Precision | Recall | F1")
    print("-" * 57)
    total_tp = total_fp = total_fn = 0
    for et in EntityType:
        tp, fp, fn = stats[et]["tp"], stats[et]["fp"], stats[et]["fn"]
        total_tp += tp
        total_fp += fp
        total_fn += fn
        prec = tp / (tp + fp) if (tp + fp) else 1.0
        rec = tp / (tp + fn) if (tp + fn) else 1.0
        f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0
        if tp + fp + fn > 0:
            print(
                f"{et.value:<12} | {tp:2d} | {fp:2d} | {fn:2d} | "
                f"{prec:9.2f} | {rec:6.2f} | {f1:.2f}"
            )

    overall_p = total_tp / (total_tp + total_fp) if (total_tp + total_fp) else 1.0
    overall_r = total_tp / (total_tp + total_fn) if (total_tp + total_fn) else 1.0
    overall_f1 = (
        2 * overall_p * overall_r / (overall_p + overall_r) if (overall_p + overall_r) else 0.0
    )
    print("-" * 57)
    print(
        f"OVERALL      | {total_tp:2d} | {total_fp:2d} | {total_fn:2d} | "
        f"{overall_p:9.2f} | {overall_r:6.2f} | {overall_f1:.2f}"
    )

    rounds = 500
    t0 = time.perf_counter()
    for _ in range(rounds):
        for sample in dataset:
            sanitizer.sanitize(sample.text)
    elapsed = time.perf_counter() - t0
    total_docs = rounds * len(dataset)
    docs_per_sec = total_docs / elapsed
    print(
        f"\nThroughput: {docs_per_sec:,.0f} docs/sec "
        f"({(elapsed / total_docs) * 1000:.3f} ms/doc)"
    )

    # Regression thresholds enforced in CI.
    assert overall_f1 >= 0.95, f"Synthetic regression F1 dropped below threshold: {overall_f1:.3f}"
    assert docs_per_sec >= 1000, f"Throughput dropped below threshold: {docs_per_sec:.1f} docs/sec"


if __name__ == "__main__":
    evaluate()
