from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from datetime import datetime
from html import unescape
from pathlib import Path
from urllib.parse import urlparse

import joblib
import pandas as pd
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_score, recall_score

from adaptive_learning import FewShotAdaptiveSystem
from ai_training.feature_extractor import extract_url_features
from model_training_manager import ModelTrainingManager
from relation_graph import GraphRelationAnalyzer

BASE_DIR = Path(__file__).resolve().parents[2]
DB_PATH = BASE_DIR / "phishing.db"
AI_DATA_DIR = BASE_DIR / "ai_training" / "data"
AI_MODEL_DIR = BASE_DIR / "ai_training" / "models"
DATASET_DIR = BASE_DIR / "ai_training" / "datasets"
CACHE_DIR = BASE_DIR / "cache"

AI_DATA_DIR.mkdir(parents=True, exist_ok=True)
DATASET_DIR.mkdir(parents=True, exist_ok=True)
CACHE_DIR.mkdir(parents=True, exist_ok=True)

GAMA_URL = "https://raw.githubusercontent.com/PhuyalGaurav/gama/main/backend/Datasets/phishing_site_urls.csv"
TRIEUH_URL = "https://raw.githubusercontent.com/Trieuh2/ml-url-phishing-classifier/main/datasets/raw_dataset.csv"

TEMP_USERNAME = "__github_training__"
TEMP_ENGINE = "github_training"
REPORT_PATH = CACHE_DIR / "github_training_workbench_report.json"
MANIFEST_PATH = DATASET_DIR / "github_training_manifest.json"
PRIMARY_DATA_PATH = AI_DATA_DIR / "github_gama_train.csv"
SECONDARY_DATA_PATH = AI_DATA_DIR / "github_trieuh_train.csv"
HOLDOUT_PATH = AI_DATA_DIR / "github_holdout.csv"

SEED = 20260327


@dataclass
class SplitBundle:
    train: pd.DataFrame
    holdout: pd.DataFrame


def normalize_url(raw: str) -> str:
    value = unescape(str(raw or "").strip())
    if not value:
        return ""
    value = value.replace("\\", "").strip("'\"")
    if not value.startswith(("http://", "https://")):
        value = "http://" + value
    value = value.replace(" ", "%20").replace("'", "")
    try:
        parsed = urlparse(value)
    except ValueError:
        return ""
    if not parsed.netloc:
        return ""
    try:
        parsed.port
    except ValueError:
        return ""
    normalized = parsed._replace(netloc=parsed.netloc.lower()).geturl()
    return normalized.rstrip("/")


def load_gama_dataset() -> pd.DataFrame:
    frame = pd.read_csv(GAMA_URL, usecols=["URL", "Label"], dtype=str)
    frame = frame.dropna(subset=["URL", "Label"]).copy()
    frame["url"] = frame["URL"].map(normalize_url)
    frame["label"] = frame["Label"].str.lower().map({"bad": 1, "good": 0})
    frame = frame.dropna(subset=["url", "label"]).copy()
    frame["label"] = frame["label"].astype(int)
    frame["source"] = "gama"
    frame = frame.drop_duplicates(subset=["url"]).reset_index(drop=True)
    return frame[["url", "label", "source"]]


def load_trieuh_dataset() -> pd.DataFrame:
    frame = pd.read_csv(TRIEUH_URL, usecols=["url", "status"], dtype=str)
    frame = frame.dropna(subset=["url", "status"]).copy()
    frame["url"] = frame["url"].map(normalize_url)
    frame["label"] = frame["status"].str.lower().map({"phishing": 1, "legitimate": 0})
    frame = frame.dropna(subset=["url", "label"]).copy()
    frame["label"] = frame["label"].astype(int)
    frame["source"] = "trieuh2"
    frame = frame.drop_duplicates(subset=["url"]).reset_index(drop=True)
    return frame[["url", "label", "source"]]


def split_per_source(
    frame: pd.DataFrame,
    holdout_per_class: int,
    train_per_class: int | None = None,
) -> SplitBundle:
    train_parts = []
    holdout_parts = []
    for label in (0, 1):
        subset = frame.loc[frame["label"] == label].sample(frac=1.0, random_state=SEED).reset_index(drop=True)
        holdout = subset.iloc[:holdout_per_class].copy()
        remaining = subset.iloc[holdout_per_class:].copy()
        if train_per_class is not None:
            remaining = remaining.iloc[:train_per_class].copy()
        holdout_parts.append(holdout)
        train_parts.append(remaining)
    train = pd.concat(train_parts, ignore_index=True).sample(frac=1.0, random_state=SEED).reset_index(drop=True)
    holdout = pd.concat(holdout_parts, ignore_index=True).sample(frac=1.0, random_state=SEED).reset_index(drop=True)
    return SplitBundle(train=train, holdout=holdout)


def prepare_training_inputs() -> dict:
    gama = load_gama_dataset()
    trieuh = load_trieuh_dataset()

    gama_split = split_per_source(gama, holdout_per_class=600, train_per_class=12000)
    trieuh_split = split_per_source(trieuh, holdout_per_class=300, train_per_class=None)

    holdout = pd.concat([gama_split.holdout, trieuh_split.holdout], ignore_index=True)
    holdout = holdout.drop_duplicates(subset=["url"]).sample(frac=1.0, random_state=SEED).reset_index(drop=True)
    holdout_urls = set(holdout["url"].tolist())

    gama_train = gama_split.train.loc[~gama_split.train["url"].isin(holdout_urls)].drop_duplicates(subset=["url"]).copy()
    trieuh_train = trieuh_split.train.loc[~trieuh_split.train["url"].isin(holdout_urls)].drop_duplicates(subset=["url"]).copy()
    primary_urls = set(gama_train["url"].tolist())
    trieuh_train = trieuh_train.loc[~trieuh_train["url"].isin(primary_urls)].copy()

    gama_export = gama_train[["url", "label"]].copy()
    trieuh_export = trieuh_train.rename(columns={"url": "URL", "label": "ClassLabel"})[["URL", "ClassLabel"]].copy()

    gama_export.to_csv(PRIMARY_DATA_PATH, index=False, encoding="utf-8")
    trieuh_export.to_csv(SECONDARY_DATA_PATH, index=False, encoding="utf-8")
    holdout.to_csv(HOLDOUT_PATH, index=False, encoding="utf-8")

    manifest = {
        "created_at": datetime.now().isoformat(),
        "seed": SEED,
        "sources": [
            {"name": "gama", "url": GAMA_URL, "train_rows": int(len(gama_export)), "holdout_rows": int(len(gama_split.holdout))},
            {"name": "trieuh2", "url": TRIEUH_URL, "train_rows": int(len(trieuh_export)), "holdout_rows": int(len(trieuh_split.holdout))},
        ],
        "paths": {
            "primary_train": str(PRIMARY_DATA_PATH),
            "secondary_train": str(SECONDARY_DATA_PATH),
            "holdout": str(HOLDOUT_PATH),
        },
    }
    MANIFEST_PATH.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    return {
        "manifest": manifest,
        "gama_train": gama_train.reset_index(drop=True),
        "trieuh_train": trieuh_train.reset_index(drop=True),
        "holdout": holdout.reset_index(drop=True),
    }


def _bootstrap_rows(training_frames: list[pd.DataFrame], per_class: int = 900) -> pd.DataFrame:
    merged = pd.concat(training_frames, ignore_index=True).drop_duplicates(subset=["url"]).copy()
    parts = []
    for label in (0, 1):
        subset = merged.loc[merged["label"] == label].sample(frac=1.0, random_state=SEED).reset_index(drop=True)
        parts.append(subset.iloc[:per_class].copy())
    return pd.concat(parts, ignore_index=True).sample(frac=1.0, random_state=SEED).reset_index(drop=True)


def _cleanup_temp_history() -> None:
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("DELETE FROM detection_history WHERE username=?", (TEMP_USERNAME,))
        conn.commit()


def insert_temp_history(rows: pd.DataFrame, session_id: str) -> int:
    _cleanup_temp_history()
    payload = []
    for index, record in rows.iterrows():
        label = int(record["label"])
        risk_level = "" if label == 1 else "正常"
        final_score = 0.96 if label == 1 else 0.04
        payload.append(
            (
                record["url"],
                "GitHub training sample",
                risk_level,
                0.05,
                0.05,
                0.85 if label == 1 else 0.05,
                final_score,
                f"github-training:{session_id}|source={record['source']}|label={label}|idx={index}",
                TEMP_USERNAME,
                TEMP_ENGINE,
            )
        )
    with sqlite3.connect(DB_PATH) as conn:
        conn.executemany(
            """
            INSERT INTO detection_history
                (url, result, risk_level, offline_score, online_score, ai_score, final_score, detail, username, used_engines)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            payload,
        )
        conn.commit()
    return len(payload)


def _metrics(y_true: list[int], y_pred: list[int]) -> dict[str, float | int]:
    matrix = confusion_matrix(y_true, y_pred, labels=[0, 1]).tolist()
    return {
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "tn": int(matrix[0][0]),
        "fp": int(matrix[0][1]),
        "fn": int(matrix[1][0]),
        "tp": int(matrix[1][1]),
    }


def evaluate_ai_model(holdout: pd.DataFrame) -> dict[str, float | int]:
    model = joblib.load(AI_MODEL_DIR / "phishing_detector_ml_fused.pkl")
    scaler = joblib.load(AI_MODEL_DIR / "scaler_fused.pkl")
    features = [extract_url_features(url) for url in holdout["url"].tolist()]
    probabilities = model.predict_proba(scaler.transform(features))[:, 1]
    predictions = [1 if score >= 0.5 else 0 for score in probabilities]
    return _metrics(holdout["label"].astype(int).tolist(), predictions)


def _risk_to_binary(risk_level: str) -> int:
    return 0 if str(risk_level or "").strip() == "正常" else 1


def evaluate_few_shot(holdout: pd.DataFrame, sample_size_per_class: int = 100) -> dict[str, float | int]:
    sampler = []
    for label in (0, 1):
        subset = holdout.loc[holdout["label"] == label].sample(
            n=min(sample_size_per_class, int((holdout["label"] == label).sum())),
            random_state=SEED,
        )
        sampler.append(subset)
    sample = pd.concat(sampler, ignore_index=True).sample(frac=1.0, random_state=SEED).reset_index(drop=True)

    system = FewShotAdaptiveSystem()
    predictions = []
    for url in sample["url"].tolist():
        result = system.analyze(url)
        predictions.append(_risk_to_binary(result.get("risk_level")))
    return _metrics(sample["label"].astype(int).tolist(), predictions)


def evaluate_gnn(holdout: pd.DataFrame, sample_size_per_class: int = 40) -> dict[str, float | int]:
    sampler = []
    for label in (0, 1):
        subset = holdout.loc[holdout["label"] == label].sample(
            n=min(sample_size_per_class, int((holdout["label"] == label).sum())),
            random_state=SEED,
        )
        sampler.append(subset)
    sample = pd.concat(sampler, ignore_index=True).sample(frac=1.0, random_state=SEED).reset_index(drop=True)

    analyzer = GraphRelationAnalyzer()
    predictions = []
    for url in sample["url"].tolist():
        result = analyzer.analyze(url)
        predictions.append(_risk_to_binary(result.get("risk_level")))
    return _metrics(sample["label"].astype(int).tolist(), predictions)


def train_few_shot_from_rows(manager: ModelTrainingManager, rows: pd.DataFrame, limit: int = 1600) -> dict[str, object]:
    sampled = rows.sample(frac=1.0, random_state=SEED).reset_index(drop=True)
    sampled = sampled.iloc[: min(limit, len(sampled))].copy()
    for _, record in sampled.iterrows():
        manager.adaptive.record_feedback(
            record["url"],
            "" if int(record["label"]) == 1 else "正常",
            source="github-training",
        )
    meta = manager.adaptive.train_and_save(limit=max(400, len(sampled)))
    manager._record_version(
        "few_shot_adaptive",
        f"github-{datetime.now().strftime('%Y%m%d-%H%M%S')}",
        f"github support samples -> {len(sampled)} | file={meta.get('file') if meta else '-'}",
    )
    return {"inserted": int(len(sampled)), "meta": meta}


def train_gnn_from_rows(manager: ModelTrainingManager, rows: pd.DataFrame) -> dict[str, object]:
    dataset_rows = [
        (record["url"], "" if int(record["label"]) == 1 else "正常")
        for _, record in rows.iterrows()
    ]
    meta = manager.gnn_trainer.train_from_url_labels(
        dataset_rows,
        epochs=52,
        hidden_dim=48,
        learning_rate=0.0025,
        method="topk",
        k=16,
        threshold=0.992,
        source_repo="https://github.com/PhuyalGaurav/gama + https://github.com/Trieuh2/ml-url-phishing-classifier",
    )
    manager._record_version(
        "graph_relation",
        f"github-{datetime.now().strftime('%Y%m%d-%H%M%S')}",
        (
            f"github graph training rows={len(dataset_rows)} -> "
            f"{meta.get('model_path') if meta else 'no-model'}"
        ),
    )
    return {"rows": int(len(dataset_rows)), "meta": meta}


def main() -> int:
    session_id = datetime.now().strftime("%Y%m%d-%H%M%S")
    prepared = prepare_training_inputs()
    manager = ModelTrainingManager()
    bootstrap_rows = _bootstrap_rows([prepared["gama_train"], prepared["trieuh_train"]], per_class=900)

    report: dict[str, object] = {
        "created_at": datetime.now().isoformat(),
        "session_id": session_id,
        "dataset_manifest": prepared["manifest"],
        "artifacts_before": manager.model_artifacts(),
    }

    try:
        inserted_rows = insert_temp_history(bootstrap_rows, session_id)
        report["temporary_history_rows"] = inserted_rows

        ai_result = manager.bootstrap_ai_model("github")
        report["ai_training"] = ai_result

        ai_metrics_file = AI_MODEL_DIR / "github_training_metrics.json"
        if ai_metrics_file.exists():
            report["ai_training_metrics_file"] = str(ai_metrics_file)
            report["ai_training_metrics"] = json.loads(ai_metrics_file.read_text(encoding="utf-8"))

        few_result = train_few_shot_from_rows(manager, bootstrap_rows, limit=1600)
        report["few_shot_training"] = few_result

        gnn_result = train_gnn_from_rows(manager, bootstrap_rows)
        report["gnn_training"] = gnn_result

        if (AI_MODEL_DIR / "few_shot" / "few_shot_prototypes.npz").exists():
            report["few_shot_activation"] = manager.activate_model(
                "few_shot",
                str(AI_MODEL_DIR / "few_shot" / "few_shot_prototypes.npz"),
            )
        if (AI_MODEL_DIR / "gnn" / "xd_ang_graphsage.pt").exists():
            report["gnn_activation"] = manager.activate_model(
                "gnn",
                str(AI_MODEL_DIR / "gnn" / "xd_ang_graphsage.pt"),
            )

        holdout = prepared["holdout"]
        report["evaluation"] = {
            "holdout_rows": int(len(holdout)),
            "ai_model": evaluate_ai_model(holdout),
            "few_shot": evaluate_few_shot(holdout),
            "gnn": evaluate_gnn(holdout),
        }
        report["artifacts_after"] = manager.model_artifacts()
    finally:
        _cleanup_temp_history()
        report["temporary_history_rows_cleaned"] = True

    REPORT_PATH.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({"report_path": str(REPORT_PATH), "evaluation": report.get("evaluation", {})}, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
