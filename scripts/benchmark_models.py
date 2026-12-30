"""Reproducible, capture-group benchmark. Research evaluation, not live certification."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import sys
import time

import numpy as np
import pandas as pd
from catboost import CatBoostClassifier
from sklearn.ensemble import RandomForestClassifier, IsolationForest, HistGradientBoostingClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (average_precision_score, confusion_matrix, precision_score,
                             recall_score, f1_score, roc_auc_score, precision_recall_curve)
from sklearn.utils.class_weight import compute_sample_weight

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from cybershield.model_features import FEATURES, MODEL_SCHEMA


def split_data(data):
    # Exact duplicate model vectors crossing partitions are excluded from later
    # partitions, not silently counted as independent observations. Conflicting
    # labels for an identical vector within a partition are excluded as ambiguous.
    seen = set()
    result = {}
    for name in ("train", "validation", "test"):
        part = data.loc[data.split == name].copy()
        rows_before = len(part)
        part["_key"] = list(map(tuple, part[list(FEATURES)].to_numpy()))
        conflicting = part.groupby("_key").label.nunique()
        part = part.loc[~part["_key"].isin(conflicting[conflicting > 1].index)]
        part = part.loc[~part["_key"].isin(seen)]
        part = part.drop_duplicates("_key")
        seen.update(part["_key"])
        if part.label.nunique() != 2:
            raise ValueError(f"{name}: insufficient independent examples from both classes")
        print(name, f"{rows_before} raw -> {len(part)} unique", part.label.value_counts().to_dict(), flush=True)
        result[name] = part
    sets = [set(result[p].capture) for p in result]
    if any(sets[i] & sets[j] for i in range(3) for j in range(i+1, 3)):
        raise ValueError("Capture group leakage")
    return result


def metrics(y, scores, threshold):
    pred = (scores >= threshold).astype(int)
    tn, fp, fn, tp = confusion_matrix(y, pred, labels=[0,1]).ravel()
    return {"pr_auc": float(average_precision_score(y, scores)),
            "roc_auc": float(roc_auc_score(y, scores)),
            "precision": float(precision_score(y, pred, zero_division=0)),
            "recall": float(recall_score(y, pred, zero_division=0)),
            "f1": float(f1_score(y, pred, zero_division=0)),
            "false_positive_rate": float(fp / max(1, fp+tn)),
            "confusion_matrix": [[int(tn), int(fp)], [int(fn), int(tp)]],
            "threshold": float(threshold)}


def threshold_on_validation(y, scores):
    # Candidate score quantiles only; use validation, never test to set threshold.
    candidates = np.unique(np.quantile(scores, np.linspace(0, 1, 201)))
    best = None
    for threshold in candidates:
        values = metrics(y, scores, threshold)
        rank = (values["false_positive_rate"] <= .05, values["f1"], -values["false_positive_rate"])
        if best is None or rank > best[0]:
            best = (rank, values)
    return best[1]


def benchmark(data_path, output):
    data = pd.read_csv(data_path)
    expected = {"capture", "split", "label", *FEATURES}
    if set(data.columns) != expected or not np.isfinite(data[list(FEATURES)]).all().all():
        raise ValueError("Invalid feature schema")
    parts = split_data(data)
    train, val, test = [parts[k] for k in ("train","validation","test")]
    X, y = train[list(FEATURES)], train.label.astype(int)
    xv, yv = val[list(FEATURES)], val.label.astype(int)
    xt, yt = test[list(FEATURES)], test.label.astype(int)
    candidates = {
        "logistic": LogisticRegression(max_iter=1000, class_weight="balanced", random_state=42),
        "random_forest": RandomForestClassifier(n_estimators=120, min_samples_leaf=3,
                                                class_weight="balanced", random_state=42, n_jobs=2),
        "hist_gradient_boosting": HistGradientBoostingClassifier(max_iter=120, max_depth=6, random_state=42),
        "catboost": CatBoostClassifier(iterations=160, depth=5, learning_rate=.08,
                                      auto_class_weights="Balanced", verbose=False, thread_count=2,
                                      random_seed=42, allow_writing_files=False),
    }
    try:
        from lightgbm import LGBMClassifier
        candidates["lightgbm"] = LGBMClassifier(n_estimators=160, learning_rate=.07, max_depth=6,
                                              class_weight="balanced", random_state=42, n_jobs=2, verbosity=-1)
    except ImportError:
        pass
    candidates["isolation_forest"] = IsolationForest(n_estimators=120, random_state=42, n_jobs=2)
    report, fitted = {}, {}
    for name, model in candidates.items():
        start = time.perf_counter()
        if name == "isolation_forest":
            model.fit(X.loc[y==0])
            score = lambda frame, model=model: -model.decision_function(frame)
        else:
            kwargs = {"sample_weight":compute_sample_weight("balanced", y)} if name=="hist_gradient_boosting" else {}
            model.fit(X, y, **kwargs)
            score = lambda frame, model=model: model.predict_proba(frame)[:,1]
        elapsed = time.perf_counter()-start
        values = threshold_on_validation(yv, score(xv))
        values["fit_seconds"] = elapsed
        report[name] = values
        fitted[name] = (model, score)
        print(name, "validation F1", round(values["f1"],4), "PR-AUC",round(values["pr_auc"],4), "FPR",round(values["false_positive_rate"],4), flush=True)
    # Prefer models meeting target, then val F1 and PR-AUC. Test stays sealed until selection.
    winner = max(report, key=lambda name:(report[name]["false_positive_rate"]<=.05, report[name]["f1"],report[name]["pr_auc"]))
    model, score = fitted[winner]
    start = time.perf_counter()
    test_score = score(xt)
    latency_per_flow_ms = 1000*(time.perf_counter()-start)/len(xt)
    test_result = metrics(yt, test_score, report[winner]["threshold"])
    result = {"schema": MODEL_SCHEMA, "model_features":list(FEATURES),
              "validation_models":report, "selected":winner, "heldout_test":test_result,
              "latency_per_flow_ms_batch":latency_per_flow_ms,
              "groups":{k:{"captures":sorted(v.capture.unique().tolist()),"n":len(v),
                           "benign":int((v.label==0).sum()),"malicious":int((v.label==1).sum())} for k,v in parts.items()},
              "score_note":"Raw model scores, not calibrated probabilities.",
              "deployment_gate":"Research benchmark only; real-device and broader independent validation required."}
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps({"selected":winner,"heldout_test":test_result,"groups":result["groups"]},indent=2))
    # Only native safe serialization for models supporting it. No unreviewed pickle.
    if winner == "catboost":
        model.save_model(str(output.with_suffix(".cbm")))
    if winner == "lightgbm":
        model.booster_.save_model(str(output.with_suffix(".txt")))
    return result

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("data", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    benchmark(args.data, args.output)