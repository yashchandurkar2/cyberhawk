"""Retrain with new labelled flows, and only keep the result if it is not worse."""
import shutil
import time
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd
from sklearn.metrics import f1_score

from . import data, model
from .data import CLASSES, RAW
from .windows import WINDOW, add_windows

TRAIN_FILE = "training_data.csv.gz"
MAX_TRAIN_ROWS = 300_000
KEEP = RAW + WINDOW + ["label"]
READ_ROWS = 500_000


def save_training(df, folder):
    df = df[KEEP]
    if len(df) > MAX_TRAIN_ROWS:
        df = df.sample(MAX_TRAIN_ROWS, random_state=42)
    tmp = Path(folder) / (TRAIN_FILE + ".tmp")
    df.to_csv(tmp, index=False, compression="gzip")
    tmp.replace(Path(folder) / TRAIN_FILE)


def load_training(folder):
    path = Path(folder) / TRAIN_FILE
    if not path.exists():
        raise ValueError("This model has no saved training data (models from before v7 do not). "
                         "Train it again first: 'python -m cyberhawk train' for the demo model or "
                         "'python -m cyberhawk train-real data' for the real-data model.")
    return pd.read_csv(path, compression="gzip")


def _score(detector, df):
    pred = detector.predict(df).label.to_numpy()
    y = df["label"].to_numpy()
    labels = [c for c in CLASSES if c in set(y)]
    benign = y == "benign"
    return {"macro_f1": round(float(f1_score(y, pred, labels=labels, average="macro", zero_division=0)), 3),
            "false_alarms": round(float((pred[benign] != "benign").mean()), 4) if benign.any() else None,
            "recall": {c: round(float((pred[y == c] == c).mean()), 3) for c in labels if c != "benign"},
            "rows": int(len(df))}


def _read_new(path):
    wanted = set(data.CIC_MAP) | set(RAW) | {"label", "src_ip", "dst_ip", "timestamp"}
    df = pd.read_csv(path, usecols=lambda c: str(c).strip() in wanted, encoding="cp1252",
                     encoding_errors="replace", low_memory=False, nrows=READ_ROWS)
    return add_windows(data.normalise(df, require_label=True))


def retrain(csv_path, folder=model.MODEL_DIR, dry_run=False, force=False, share=0.7):
    folder = Path(folder)
    old = model.Detector.load(folder)
    old_train = load_training(folder)
    new = _read_new(csv_path)
    if len(new) < 200:
        raise ValueError("Need at least 200 labelled flows to retrain.")
    add, held = model.split_by_time(new, share)  # later flows are kept out to judge the result honestly
    if held.empty or not (held.label != "benign").any():
        raise ValueError("After setting aside the later flows, no attack rows were left to test on.")
    before = _score(old, held)
    merged = pd.concat([old_train[KEEP], add[KEEP]], ignore_index=True)
    fresh = model.Detector().fit(merged)
    after = _score(fresh, held)
    worse = (after["false_alarms"] or 0) > (before["false_alarms"] or 0) + 0.02 or after["macro_f1"] < before["macro_f1"] - 0.02
    saved = not dry_run and (force or not worse)
    report = {"file": Path(csv_path).name, "rows_added": int(len(add)), "held_out": int(len(held)),
              "before": before, "after": after, "worse": bool(worse), "saved": bool(saved),
              "note": "The held-out flows come right after the flows added, so scores are optimistic for "
                      "repetitive traffic. Treat them as 'can it learn this', not as a forecast."}
    if saved:
        stamp = time.strftime("%Y%m%d-%H%M%S")
        for name in (model.MODEL_FILE, TRAIN_FILE, "metrics.json"):
            if (folder / name).exists():
                shutil.copy2(folder / name, folder / f"{name}.bak-{stamp}")
        fresh.save(folder)
        save_training(merged, folder)
        try:
            import json
            metrics = json.loads((folder / "metrics.json").read_text())
            metrics.setdefault("retrains", []).append(
                {"when": datetime.now(timezone.utc).isoformat(timespec="seconds"), **{k: report[k] for k in
                 ("file", "rows_added", "held_out", "before", "after")}})
            metrics["retrains"] = metrics["retrains"][-20:]
            model.write_json(folder / "metrics.json", metrics)
        except (OSError, ValueError):
            pass
    return report
