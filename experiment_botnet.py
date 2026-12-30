"""Botnet drift experiment. Reads the data folder, changes nothing and saves no model.

Compares a few ways of training the classifier and reports, for each one, botnet recall and the cost
(false alarms on normal traffic, macro F1). Run:  python experiment_botnet.py data
Every number comes from held-out, later-in-time flows. Nothing here is tuned on the test rows except the
choice of which variant to report, so treat the best variant as a hypothesis to confirm, not a result.
"""
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import f1_score

from cyberhawk import model, realdata
from cyberhawk.data import CLASSES

RATIOS = ["sent_share", "avg_packet", "syn_share", "syn_count", "ack_count", "rst_count", "dst_port"]
RAW_COLS = ["duration_s", "fwd_packets", "bwd_packets", "fwd_bytes", "bwd_bytes", "syn_count", "ack_count",
            "rst_count", "dst_port"]
WIN = ["src_flows_5m", "service_flows_5m", "src_ports_5m", "timing_variation"]
DERIVED = ["bytes_per_s", "packets_per_s", "sent_share", "avg_packet", "syn_share"]
ALL = RAW_COLS + WIN + DERIVED

VARIANTS = {  # name: (columns, forest settings)
    "A current (all features)": (ALL, {}),
    "B without 5-minute window features": (RAW_COLS + DERIVED, {}),
    "C ratios and flags only": (RATIOS, {}),
    "D all features, simpler trees": (ALL, {"max_depth": 8, "min_samples_leaf": 20, "max_features": 0.5}),
    "E ratios only, simpler trees": (RATIOS, {"max_depth": 8, "min_samples_leaf": 20, "max_features": 0.7}),
    "F without raw size and speed": (["syn_count", "ack_count", "rst_count", "dst_port", "sent_share",
                                      "syn_share", "src_flows_5m", "service_flows_5m", "src_ports_5m"], {}),
}


def time_sorted(df):
    t = pd.to_datetime(df["timestamp"], errors="coerce", format="mixed")
    return df.assign(_t=t).sort_values("_t", kind="stable").drop(columns="_t")


def window(df, lo, hi):
    """Rows of each class between the lo and hi share of that class's time order."""
    df = time_sorted(df)
    pos = df.groupby("label").cumcount() / df.groupby("label")["label"].transform("size")
    return df[(pos >= lo) & (pos < hi)]


def score(train, test, cols, extra, seed=42):
    xt, xe = model.features(train), model.features(test)
    rf = RandomForestClassifier(n_estimators=120, min_samples_leaf=extra.pop("min_samples_leaf", 3),
                                class_weight="balanced_subsample", n_jobs=-1, random_state=seed, **extra)
    rf.fit(xt[cols], train["label"])
    pred = rf.predict(xe[cols])
    y = test["label"].to_numpy()
    labels = [c for c in CLASSES if c in set(y)]
    bot = y == "botnet_beacon"
    benign = y == "benign"
    return {"botnet recall": float((pred[bot] == "botnet_beacon").mean()) if bot.any() else np.nan,
            "botnet flagged (any alert)": float((pred[bot] != "benign").mean()) if bot.any() else np.nan,
            "false alarms": float((pred[benign] != "benign").mean()),
            "macro F1": float(f1_score(y, pred, labels=labels, average="macro", zero_division=0))}


def main(folder="data", cap=15000):
    files = sorted(p for p in Path(folder).rglob("*.csv"))
    if not files:
        sys.exit(f"No CSV files in {folder}")
    parts = []
    for p in files:
        print("Reading", p.name, flush=True)
        try:
            parts.append(realdata.load_file(p, int(cap)))
        except ValueError as err:
            print("  skipped:", err)
    scenarios = {
        "1. As in the README: train on the earlier 75%, test on the later 25%": ((0, .75), (.75, 1)),
        "2. Retrain with a little recent data: train on the earlier 75% plus the next 10%, test on the last 15%":
            ((0, .85), (.85, 1)),
    }
    for title, (tr, te) in scenarios.items():
        train = pd.concat([window(p, *tr) for p in parts], ignore_index=True)
        test = pd.concat([window(p, *te) for p in parts], ignore_index=True)
        print(f"\n{title}\n  train rows {len(train):,}, test rows {len(test):,}, "
              f"botnet in test {int((test.label == 'botnet_beacon').sum())}")
        rows = {}
        for name, (cols, extra) in VARIANTS.items():
            t0 = time.time()
            rows[name] = score(train, test, cols, dict(extra))
            print(f"  done {name} ({time.time() - t0:.0f}s)", flush=True)
        print(pd.DataFrame(rows).T.round(3).to_string())


if __name__ == "__main__":
    main(*sys.argv[1:])
