from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import ExtraTreesClassifier, GradientBoostingClassifier, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
MODELS_DIR = BASE_DIR / "models"
MODELS_DIR.mkdir(parents=True, exist_ok=True)

PRIMARY_DATASET = DATA_DIR / "github_gama_train.csv"
SECONDARY_DATASET = DATA_DIR / "github_trieuh_train.csv"
IMPORTED_DATASET = Path(os.environ.get("TRAINING_IMPORTED_DATASET") or (DATA_DIR / "imported_training_samples.csv"))
METRICS_PATH = MODELS_DIR / "github_training_metrics.json"
MODEL_PATH = MODELS_DIR / "phishing_detector_ml_fused.pkl"
SCALER_PATH = MODELS_DIR / "scaler_fused.pkl"

sys.path.append(str(BASE_DIR))
from feature_extractor import extract_url_features  # noqa: E402


def load_and_extract(path: Path, url_col: str, label_col: str) -> tuple[np.ndarray, np.ndarray]:
    if not path.exists():
        raise FileNotFoundError(f"dataset not found: {path}")
    frame = pd.read_csv(path)
    frame = frame.dropna(subset=[url_col, label_col]).copy()
    urls = frame[url_col].astype(str).tolist()
    labels = frame[label_col].astype(int).tolist()
    features = [extract_url_features(url) for url in urls]
    return np.asarray(features, dtype=np.float32), np.asarray(labels, dtype=np.int64)


def load_optional_dataset(path: Path, url_col: str, label_col: str) -> tuple[np.ndarray | None, np.ndarray | None, int]:
    if not path.exists():
        return None, None, 0
    x_data, y_data = load_and_extract(path, url_col, label_col)
    if len(y_data) == 0:
        return None, None, 0
    return x_data, y_data, int(len(y_data))


def positive_metrics(y_true: np.ndarray, y_pred: np.ndarray) -> dict[str, float]:
    return {
        "accuracy": float(accuracy_score(y_true, y_pred)),
        "precision": float(precision_score(y_true, y_pred, zero_division=0)),
        "recall": float(recall_score(y_true, y_pred, zero_division=0)),
        "f1": float(f1_score(y_true, y_pred, zero_division=0)),
    }


def main() -> int:
    x_primary, y_primary = load_and_extract(PRIMARY_DATASET, "url", "label")
    x_secondary, y_secondary = load_and_extract(SECONDARY_DATASET, "URL", "ClassLabel")

    x_parts = [x_primary, x_secondary]
    y_parts = [y_primary, y_secondary]
    imported_count = 0
    imported_x, imported_y, imported_count = load_optional_dataset(IMPORTED_DATASET, "url", "label")
    if imported_count:
        x_parts.append(imported_x)
        y_parts.append(imported_y)

    x_all = np.vstack(x_parts)
    y_all = np.concatenate(y_parts)

    x_train, x_test, y_train, y_test = train_test_split(
        x_all,
        y_all,
        test_size=0.2,
        random_state=42,
        stratify=y_all,
    )
    x_train, x_val, y_train, y_val = train_test_split(
        x_train,
        y_train,
        test_size=0.2,
        random_state=42,
        stratify=y_train,
    )

    scaler = StandardScaler()
    x_train_scaled = scaler.fit_transform(x_train)
    x_val_scaled = scaler.transform(x_val)
    x_test_scaled = scaler.transform(x_test)

    models = {
        "RandomForest": RandomForestClassifier(
            n_estimators=260,
            max_depth=24,
            min_samples_split=4,
            random_state=42,
            n_jobs=-1,
            class_weight="balanced_subsample",
        ),
        "ExtraTrees": ExtraTreesClassifier(
            n_estimators=280,
            max_depth=26,
            min_samples_split=4,
            random_state=42,
            n_jobs=-1,
            class_weight="balanced_subsample",
        ),
        "GradientBoosting": GradientBoostingClassifier(
            n_estimators=150,
            learning_rate=0.08,
            max_depth=3,
            random_state=42,
        ),
        "LogisticRegression": LogisticRegression(
            max_iter=1600,
            C=1.4,
            class_weight="balanced",
            random_state=42,
        ),
    }

    leaderboard: dict[str, dict[str, object]] = {}
    best_name = ""
    best_model = None
    best_key = (-1.0, -1.0, -1.0)

    for name, model in models.items():
        model.fit(x_train_scaled, y_train)
        val_pred = model.predict(x_val_scaled)
        val_metrics = positive_metrics(y_val, val_pred)
        key = (
            val_metrics["recall"],
            val_metrics["f1"],
            val_metrics["accuracy"],
        )
        leaderboard[name] = {"validation": val_metrics}
        if key > best_key:
            best_key = key
            best_name = name
            best_model = model

    assert best_model is not None
    test_pred = best_model.predict(x_test_scaled)
    test_metrics = positive_metrics(y_test, test_pred)

    joblib.dump(best_model, MODEL_PATH)
    joblib.dump(scaler, SCALER_PATH)

    payload = {
        "datasets": {
            "primary": str(PRIMARY_DATASET),
            "secondary": str(SECONDARY_DATASET),
            "imported": str(IMPORTED_DATASET) if imported_count else "",
        },
        "counts": {
            "train": int(len(y_train)),
            "validation": int(len(y_val)),
            "test": int(len(y_test)),
            "imported": imported_count,
            "positive_train": int(y_train.sum()),
            "positive_validation": int(y_val.sum()),
            "positive_test": int(y_test.sum()),
        },
        "best_model": best_name,
        "validation_models": leaderboard,
        "test_metrics": test_metrics,
        "model_path": str(MODEL_PATH),
        "scaler_path": str(SCALER_PATH),
    }
    METRICS_PATH.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(payload, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
