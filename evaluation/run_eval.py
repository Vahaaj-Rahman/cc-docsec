"""
Precision/Recall/F1 evaluation framework.
Usage: python -m evaluation.run_eval
"""
from __future__ import annotations
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from core.scanner import scan_regex, scan_entropy, ScanResult
from analysis.risk_scorer import compute_risk
from db.db_manager import init_db


def run_eval(results_path: Path | None = None) -> dict:
    if results_path is None:
        results_path = Path(__file__).parent / "expected_results.json"

    cases = json.loads(results_path.read_text())
    tp = fp = fn = 0
    passed = failed = 0

    for case in cases:
        text = case["text"]
        expected = case["expected_detections"]
        min_risk = case.get("expected_min_risk", 0)

        regex_hits = scan_regex(text, 1)
        ent_hits = scan_entropy(text, 1)

        result = ScanResult(regex=regex_hits, entropy=ent_hits)
        risk = compute_risk(result, len(text))

        found_types: set[str] = set()
        found_patterns: set[str] = set()
        for h in regex_hits:
            found_types.add("regex")
            found_patterns.add(h.pattern_name)
        for h in ent_hits:
            found_types.add("entropy")

        case_tp = case_fp = case_fn = 0
        for exp in expected:
            det_type = exp.get("type")
            pat = exp.get("pattern")
            if det_type == "regex":
                if pat in found_patterns:
                    case_tp += 1
                else:
                    case_fn += 1
            elif det_type == "entropy":
                if "entropy" in found_types:
                    case_tp += 1
                else:
                    case_fn += 1

        risk_ok = risk >= min_risk
        if case_tp == len(expected) and risk_ok:
            passed += 1
        else:
            failed += 1
            print(f"FAIL [{case['test_id']}] {case['description']}")
            print(f"  Expected: {expected}")
            print(f"  Found regex: {found_patterns}, entropy: {'entropy' in found_types}")
            print(f"  Risk: {risk} (expected >= {min_risk})")

        tp += case_tp
        fn += case_fn

    total_expected = sum(len(c["expected_detections"]) for c in cases)
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) > 0 else 0.0

    metrics = {
        "cases": len(cases),
        "passed": passed,
        "failed": failed,
        "precision": round(precision, 3),
        "recall": round(recall, 3),
        "f1": round(f1, 3),
    }

    print(f"\n{'='*40}")
    print(f"Cases: {len(cases)} | Passed: {passed} | Failed: {failed}")
    print(f"Precision: {precision:.3f}  Recall: {recall:.3f}  F1: {f1:.3f}")
    return metrics


if __name__ == "__main__":
    init_db()
    run_eval()
