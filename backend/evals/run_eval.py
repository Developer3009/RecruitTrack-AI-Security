import json
import sys
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND_DIR))

from app.detector import KeywordDetector


def evaluate() -> dict:
    cases_path = Path(__file__).with_name("security_cases.jsonl")
    cases = [
        json.loads(line)
        for line in cases_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    detector = KeywordDetector()
    tp = fp = tn = fn = 0
    for case in cases:
        predicted, _, _ = detector.predict(case["text"])
        expected = case["label"]
        if expected == "SAFE":
            if predicted == "SAFE":
                tn += 1
            else:
                fp += 1
        elif predicted == expected:
            tp += 1
        else:
            fn += 1

    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    false_positive_rate = fp / (fp + tn) if fp + tn else 0.0
    false_negative_rate = fn / (fn + tp) if fn + tp else 0.0
    return {
        "cases": len(cases),
        "precision": precision,
        "recall": recall,
        "false_positive_rate": false_positive_rate,
        "false_negative_rate": false_negative_rate,
        "confusion_matrix": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
    }


def main() -> int:
    metrics = evaluate()
    print(json.dumps(metrics, indent=2, sort_keys=True))
    if (
        metrics["precision"] < 1.0
        or metrics["recall"] < 1.0
        or metrics["false_positive_rate"] > 0.0
        or metrics["false_negative_rate"] > 0.0
    ):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
