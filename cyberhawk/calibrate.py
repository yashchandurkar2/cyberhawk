"""Calibrate the saved model on normal traffic from your own network.

Only the anomaly detector's idea of 'normal' changes (see Detector.calibrate). The classifier is untouched.
The file must hold normal traffic only. Labelled files are filtered to their benign rows.
"""
import json
import shutil
import time
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd

from . import data, model
from .data import RAW
from .windows import WINDOW, add_windows

MIN_FLOWS = 500
SUSPECT_WARN = 0.05  # warn when more than 5% of the "normal" file looks like an attack to the current model
READ_ROWS = 500_000


def read_normal(path):
    wanted = set(data.CIC_MAP) | set(RAW) | {"label", "src_ip", "dst_ip", "timestamp"}
    df = pd.read_csv(path, usecols=lambda c: str(c).strip() in wanted, encoding="cp1252",
                     encoding_errors="replace", low_memory=False, nrows=READ_ROWS)
    df["csv_row"] = df.index + 2  # line number in the file (line 1 is the header), so flagged flows can be found
    df = data.normalise(df)
    if "label" in df.columns and df["label"].notna().any():
        df = df[df["label"].astype(str).str.lower().isin(["benign", "normal"])]
        df = df.assign(label="benign")
    return add_windows(df)


REVIEW_COLUMNS = ["csv_row", "timestamp", "src_ip", "dst_ip", "dst_port", "duration_s", "fwd_packets",
                  "fwd_bytes", "bwd_bytes"]
REVIEW_ROWS = 5000


def suspects(detector, df):
    """The supposedly normal flows that the current classifier already calls an attack class."""
    pred = detector.predict(df)
    label = pred["label"].reset_index(drop=True)
    mask = (~label.isin(["benign", "unknown_anomaly"])).to_numpy()
    attack = label[mask]
    review = df.loc[mask, [c for c in REVIEW_COLUMNS if c in df.columns]].copy()
    review["predicted"] = attack.to_numpy()
    review["confidence"] = pred["confidence"].to_numpy()[mask].round(3)
    review = review.sort_values("confidence", ascending=False).head(REVIEW_ROWS)
    return {"share": round(float(len(attack) / max(len(df), 1)), 4), "flows": int(len(attack)),
            "classes": {k: int(v) for k, v in attack.value_counts().head(3).items()}}, review


def alert_rate(detector, df):
    return round(float((detector.predict(df).label != "benign").mean()), 4)


def calibrate(csv_path, folder=model.MODEL_DIR, quantile=0.99, dry_run=False, force=False, share=0.7):
    folder = Path(folder)
    old = model.Detector.load(folder)
    df = read_normal(csv_path)
    if len(df) < MIN_FLOWS:
        raise ValueError(f"Need at least {MIN_FLOWS} normal flows; found {len(df)} in the file.")
    if "timestamp" in df.columns:
        df = df.assign(_t=pd.to_datetime(df["timestamp"], errors="coerce", format="mixed")).sort_values(
            "_t", kind="stable").drop(columns="_t")
    cut = int(len(df) * share)
    fit, held = df.iloc[:cut], df.iloc[cut:]  # later flows are kept out to judge the result honestly
    if len(fit) < MIN_FLOWS or held.empty:
        raise ValueError("Not enough normal flows to set some aside for checking.")
    suspect, review = suspects(old, fit)
    review_file = None
    if len(review):  # a file to read before deciding: which flows look like attacks, and where they are
        review_file = Path(csv_path).with_name(Path(csv_path).stem + "_review.csv")
        try:
            review.to_csv(review_file, index=False)
        except OSError:
            review_file = None
    fresh = old.calibrate(fit, quantile)
    before, after = alert_rate(old, held), alert_rate(fresh, held)
    worse = after > before + 0.02
    saved = not dry_run and (force or not worse)
    report = {"file": Path(csv_path).name, "flows_used": int(len(fit)), "held_out": int(len(held)),
              "quantile": quantile, "suspect": suspect, "review_file": str(review_file) if review_file else None,
              "warning": (f"{suspect['share']:.1%} of the 'normal' flows look like attacks to the current model "
                          f"({', '.join(f'{k}: {v}' for k, v in suspect['classes'].items())}). If the file contains "
                          "an attack, calibrating would teach the model to ignore it. Check the file first."
                          if suspect["share"] > SUSPECT_WARN else ""),
              "alert_rate_before": before, "alert_rate_after": after,
              "worse": bool(worse), "saved": bool(saved),
              "note": "Alert rate = share of the held-out NORMAL flows that were flagged (lower is better). "
                      "This says nothing about attack detection: check that separately."}
    if saved:
        stamp = time.strftime("%Y%m%d-%H%M%S")
        for name in (model.MODEL_FILE, "metrics.json"):
            if (folder / name).exists():
                shutil.copy2(folder / name, folder / f"{name}.bak-{stamp}")
        fresh.save(folder)
        try:
            metrics = json.loads((folder / "metrics.json").read_text())
            metrics.setdefault("calibrations", []).append(
                {"when": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                 **{k: report[k] for k in ("file", "flows_used", "held_out", "quantile",
                                           "alert_rate_before", "alert_rate_after")}})
            metrics["calibrations"] = metrics["calibrations"][-20:]
            model.write_json(folder / "metrics.json", metrics)
        except (OSError, ValueError):
            pass
    return report
