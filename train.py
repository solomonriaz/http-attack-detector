"""Detect attacks in HTTP requests from CSIC 2010, and find out which
results survive once the dataset's shortcuts are taken away.

    python scripts/download.py && python train.py

Writes metrics.json; every number in the README comes from it.
"""

import json
import pathlib

import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, roc_auc_score, roc_curve

from src.parse import parse
from src.signatures import matches

ROOT = pathlib.Path(__file__).resolve().parent
SEED = 7


def report(y, score) -> dict:
    fpr, tpr, _ = roc_curve(y, score)
    return {"roc_auc": round(float(roc_auc_score(y, score)), 4),
            "pr_auc": round(float(average_precision_score(y, score)), 4),
            "recall_at_1pct_fpr": round(float(np.interp(0.01, fpr, tpr)), 4),
            "recall_at_0.1pct_fpr": round(float(np.interp(0.001, fpr, tpr)), 4)}


def at_point(y, flagged) -> dict:
    flagged = np.asarray(flagged, bool)
    return {"recall": round(float(flagged[y == 1].mean()), 4),
            "false_positive_rate": round(float(flagged[y == 0].mean()), 4)}


def main() -> None:
    load = lambda f: parse((ROOT / "data" / f).read_text(encoding="latin-1"))
    normal_train, normal_test = load("normalTrafficTraining.txt"), load("normalTrafficTest.txt")
    attacks = load("anomalousTrafficTest.txt")

    # Attacks are split 50/50 between training and test. Exact duplicate
    # payloads are kept on one side only, so the test set is never a copy.
    rng = np.random.default_rng(SEED)
    groups = {}
    for r in attacks:
        groups.setdefault(r.method + r.payload, []).append(r)
    keys = list(groups)
    rng.shuffle(keys)
    half = len(keys) // 2
    atk_train = [r for k in keys[:half] for r in groups[k]]
    atk_test = [r for k in keys[half:] for r in groups[k]]
    train_payloads = {r.method + r.payload for r in normal_train}
    normal_test = [r for r in normal_test if r.method + r.payload not in train_payloads]

    train = normal_train + atk_train
    test = normal_test + atk_test
    y_train = np.r_[np.zeros(len(normal_train)), np.ones(len(atk_train))]
    y_test = np.r_[np.zeros(len(normal_test)), np.ones(len(atk_test))]

    known_paths = {r.path for r in normal_train}
    results = {"data": {
        "train_normal": len(normal_train), "train_attack": len(atk_train),
        "test_normal": len(normal_test), "test_attack": len(atk_test),
        "normal_paths": len(known_paths),
        "attack_paths": len({r.path for r in attacks}),
        "test_attacks_on_known_paths": int(sum(r.path in known_paths for r in atk_test)),
    }}

    # Shortcut 1: in this dataset normal traffic only ever hits 28 pages.
    unknown = np.array([r.path not in known_paths or r.method == "PUT" for r in test])
    results["shortcut_unknown_path_rule"] = at_point(y_test, unknown)

    # Baseline: signature rules.
    sig = np.array([bool(matches(r.payload)) for r in test])
    results["signature_rules"] = at_point(y_test, sig)

    # Model: character 1-5 grams of the decoded path, query and body.
    vec = TfidfVectorizer(analyzer="char", ngram_range=(1, 5), min_df=3, sublinear_tf=True,
                          max_features=400_000, lowercase=True)
    Xtr = vec.fit_transform([r.payload for r in train])
    Xte = vec.transform([r.payload for r in test])
    clf = LogisticRegression(max_iter=4000).fit(Xtr, y_train)
    score = clf.predict_proba(Xte)[:, 1]
    results["char_ngram_logistic"] = report(y_test, score)

    # The honest slice: only requests to the 28 pages normal users visit,
    # so the path gives nothing away and the attack must be in the values.
    known = ~unknown
    results["known_paths_only"] = {
        "test_normal": int((known & (y_test == 0)).sum()),
        "test_attack": int((known & (y_test == 1)).sum()),
        "signature_rules": at_point(y_test[known], sig[known]),
        "char_ngram_logistic": report(y_test[known], score[known]),
    }
    # Training without the path, so the model cannot learn page names either.
    vec2 = TfidfVectorizer(analyzer="char", ngram_range=(1, 5), min_df=3, sublinear_tf=True,
                           max_features=400_000)
    strip = lambda r: r.payload.split("?", 1)[1] if "?" in r.payload else r.payload
    clf2 = LogisticRegression(max_iter=4000).fit(vec2.fit_transform([strip(r) for r in train]), y_train)
    score2 = clf2.predict_proba(vec2.transform([strip(r) for r in test]))[:, 1]
    results["known_paths_only"]["char_ngram_logistic_values_only"] = report(y_test[known], score2[known])

    # Which attacks on known pages does the model still miss at 1% FPR?
    fpr, tpr, thr = roc_curve(y_test[known], score2[known])
    cut = thr[np.searchsorted(fpr, 0.01, side="right") - 1]
    missed = [r for r, s, k, y in zip(test, score2, known, y_test) if k and y == 1 and s < cut]
    results["known_paths_only"]["missed_at_1pct_fpr"] = len(missed)
    results["known_paths_only"]["missed_with_a_signature_match"] = int(sum(bool(matches(r.payload)) for r in missed))

    (ROOT / "metrics.json").write_text(json.dumps(results, indent=2) + "\n")
    print(json.dumps(results, indent=2))
    (ROOT / "data" / "missed_examples.txt").write_text(
        "\n".join(r.payload[:300].replace("\n", " | ") for r in missed[:40]), encoding="utf-8")


if __name__ == "__main__":
    main()
