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
    df = data.normalise(df)
    if "label" in df.columns and df["label"].notna().any():
        df = df[df["label"].astype(str).str.lower().isin(["benign", "normal"])]
        df = df.assign(label="benign")
    return add_windows(df)


def suspects(detector, df):
    """How many of the supposedly normal flows does the current classifier already call an attack class?"""
    label = detector.predict(df).label
    attack = label[~label.isin(["benign", "unknown_anomaly"])]
    return {"share": round(float(len(attack) / max(len(df), 1)), 4), "flows": int(len(attack)),
            "classes": {k: int(v) for k, v in attack.value_counts().head(3).items()}}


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
    suspect = suspects(old, fit)
    fresh = old.calibrate(fit, quantile)
    before, after = alert_rate(old, held), alert_rate(fresh, held)
    worse = after > before + 0.02
    saved = not dry_run and (force or not worse)
    report = {"file": Path(csv_path).name, "flows_used": int(len(fit)), "held_out": int(len(held)),
              "quantile": quantile, "suspect": suspect,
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
