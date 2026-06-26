from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import ExtraTreesClassifier
from sklearn.linear_model import LogisticRegression, SGDClassifier
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
MODELS_DIR = BASE_DIR / "models"
MODELS_DIR.mkdir(parents=True, exist_ok=True)

TRAIN_DATASET = Path(os.environ.get("TRAINING_IMPORTED_DATASET") or (DATA_DIR / "github_large_train.csv"))
METRICS_PATH = MODELS_DIR / "github_large_training_metrics.json"
MODEL_PATH = MODELS_DIR / "phishing_detector_ml_fused.pkl"
SCALER_PATH = MODELS_DIR / "scaler_fused.pkl"
SEED = 20260403

sys.path.append(str(BASE_DIR))
from feature_extractor import extract_url_features  # noqa: E402


def _positive_metrics(y_true: np.ndarray, y_pred: np.ndarray) -> dict[str, float]:
    return {
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
    }


def _load_training_frame(path: Path) -> pd.DataFrame:
    if not path.exists():
        raise FileNotFoundError(f"dataset not found: {path}")
    frame = pd.read_csv(path, usecols=["url", "label"], dtype={"url": str, "label": np.int8})
    frame = frame.dropna(subset=["url", "label"]).copy()
    frame["url"] = frame["url"].astype(str).str.strip()
    frame = frame.loc[frame["url"] != ""].copy()
    frame["label"] = frame["label"].astype(np.int8)
    return frame.reset_index(drop=True)


def _build_feature_matrix(urls: list[str], batch_size: int = 20000) -> np.ndarray:
    sample_feature = extract_url_features("https://example.com/")
    feature_dim = len(sample_feature)
    matrix = np.empty((len(urls), feature_dim), dtype=np.float32)
    total = len(urls)
    for start in range(0, total, batch_size):
        end = min(start + batch_size, total)
        batch = urls[start:end]
        matrix[start:end] = np.asarray([extract_url_features(url) for url in batch], dtype=np.float32)
        print(f"[feature] {end}/{total}")
    return matrix


def _stratified_subset(x_data: np.ndarray, y_data: np.ndarray, per_class: int) -> tuple[np.ndarray, np.ndarray]:
    rng = np.random.default_rng(SEED)
    indices = []
    for label in (0, 1):
        label_idx = np.flatnonzero(y_data == label)
        if len(label_idx) == 0:
            continue
        take = min(per_class, len(label_idx))
        picked = rng.choice(label_idx, size=take, replace=False)
        indices.append(np.sort(picked))
    if not indices:
        return x_data, y_data
    merged = np.concatenate(indices)
    rng.shuffle(merged)
    return x_data[merged], y_data[merged]


def main() -> int:
    started_at = time.time()
    frame = _load_training_frame(TRAIN_DATASET)
    urls = frame["url"].tolist()
    labels = frame["label"].astype(np.int8).to_numpy()

    x_all = _build_feature_matrix(urls)
    y_all = labels

    x_train, x_test, y_train, y_test = train_test_split(
        x_all,
        y_all,
        test_size=0.12,
        random_state=SEED,
        stratify=y_all,
    )
    x_train, x_val, y_train, y_val = train_test_split(
        x_train,
        y_train,
        test_size=0.12,
        random_state=SEED,
        stratify=y_train,
    )

    scaler = StandardScaler(copy=False)
    x_train_scaled = scaler.fit_transform(x_train.astype(np.float32, copy=False))
    x_val_scaled = scaler.transform(x_val.astype(np.float32, copy=False))
    x_test_scaled = scaler.transform(x_test.astype(np.float32, copy=False))

    tree_x_train, tree_y_train = _stratified_subset(x_train_scaled, y_train, per_class=125000)

    models = {
        "SGDLogLoss": SGDClassifier(
            loss="log_loss",
            penalty="elasticnet",
            alpha=1e-5,
            l1_ratio=0.02,
            max_iter=1800,
            tol=1e-4,
            class_weight="balanced",
            early_stopping=True,
            validation_fraction=0.08,
            n_iter_no_change=6,
            random_state=SEED,
        ),
        "LogisticRegression": LogisticRegression(
            solver="saga",
            max_iter=900,
            C=1.25,
            class_weight="balanced",
            random_state=SEED,
        ),
        "ExtraTreesSubset": ExtraTreesClassifier(
            n_estimators=180,
            max_depth=28,
            min_samples_leaf=2,
            min_samples_split=4,
            random_state=SEED,
            n_jobs=-1,
            class_weight="balanced_subsample",
        ),
    }

    leaderboard: dict[str, dict[str, object]] = {}
    best_name = ""
    best_model = None
    best_key = (-1.0, -1.0, -1.0)

    for name, model in models.items():
        fit_started = time.time()
        if name == "ExtraTreesSubset":
            model.fit(tree_x_train, tree_y_train)
        else:
            model.fit(x_train_scaled, y_train)
        val_pred = model.predict(x_val_scaled)
        val_metrics = _positive_metrics(y_val, val_pred)
        key = (val_metrics["recall"], val_metrics["f1"], val_metrics["accuracy"])
        leaderboard[name] = {
            "validation": val_metrics,
            "fit_seconds": round(time.time() - fit_started, 2),
            "fit_rows": int(len(tree_y_train) if name == "ExtraTreesSubset" else len(y_train)),
        }
        if key > best_key:
            best_key = key
            best_name = name
            best_model = model

    assert best_model is not None
    test_pred = best_model.predict(x_test_scaled)
    test_metrics = _positive_metrics(y_test, test_pred)

    joblib.dump(best_model, MODEL_PATH)
    joblib.dump(scaler, SCALER_PATH)

    payload = {
        "dataset": str(TRAIN_DATASET),
        "counts": {
            "all_rows": int(len(y_all)),
            "train": int(len(y_train)),
            "validation": int(len(y_val)),
            "test": int(len(y_test)),
            "positive_all": int(y_all.sum()),
            "positive_train": int(y_train.sum()),
            "positive_validation": int(y_val.sum()),
            "positive_test": int(y_test.sum()),
        },
        "feature_count": int(x_all.shape[1]),
        "best_model": best_name,
        "validation_models": leaderboard,
        "test_metrics": test_metrics,
        "model_path": str(MODEL_PATH),
        "scaler_path": str(SCALER_PATH),
        "elapsed_seconds": round(time.time() - started_at, 2),
    }
    METRICS_PATH.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(payload, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
