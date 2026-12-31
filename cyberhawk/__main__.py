"""CLI: python -m cyberhawk [serve|train|scan FILE]"""
import argparse
import os

import pandas as pd

from . import analyst, data, model
from .pipeline import analyse


def main():
    p = argparse.ArgumentParser(prog="cyberhawk")
    sub = p.add_subparsers(dest="cmd")
    s = sub.add_parser("serve")
    s.add_argument("--port", type=int, default=8000)
    s.add_argument("--host", default=os.getenv("CYBERHAWK_HOST", "127.0.0.1"),
                   help="address to listen on; leave as 127.0.0.1 unless you run inside a container")
    t = sub.add_parser("train")
    t.add_argument("--csv", help="labelled CSV (native or CIC-IDS2017 columns)")
    r = sub.add_parser("train-real", help="train on a folder of CIC-IDS2017 CSV files")
    r.add_argument("folder", nargs="?", default="data")
    rt = sub.add_parser("retrain", help="add new labelled flows to the training data and retrain")
    rt.add_argument("file")
    rt.add_argument("--real", action="store_true", help="retrain the real-data model instead of the demo model")
    rt.add_argument("--dry-run", action="store_true", help="show the before/after scores without saving")
    rt.add_argument("--force", action="store_true", help="save even if the new model scores worse")
    cb = sub.add_parser("calibrate", help="re-learn what normal looks like from normal traffic on your network")
    cb.add_argument("file", help="CSV of NORMAL traffic only (labelled files are filtered to benign rows)")
    cb.add_argument("--real", action="store_true", help="calibrate the real-data model instead of the demo model")
    cb.add_argument("--quantile", type=float, default=0.99, help="share of normal flows allowed below the alert line")
    cb.add_argument("--dry-run", action="store_true", help="show the before/after alert rate without saving")
    cb.add_argument("--force", action="store_true", help="save even if the alert rate got worse")
    c = sub.add_parser("scan")
    c.add_argument("file")
    a = p.parse_args()

    if a.cmd == "train":
        if a.csv:
            df = data.normalise(pd.read_csv(a.csv, encoding_errors="replace"), require_label=True)
            m = model.train(df, source=a.csv)
        else:
            m = model.train_synthetic()
        print(f"Macro F1: {m['macro_f1']}  False-positive rate: {m['false_positive_rate']}")
        print("Unseen-attack detection:", m["unseen_attack_detection"])
        old = m["baseline"]
        print(f"Without timing features -> Macro F1: {old['macro_f1']}  False-positive rate: {old['false_positive_rate']}")
        print("Unseen-attack detection:", old["unseen_attack_detection"])
    elif a.cmd == "train-real":
        from .realdata import REAL_DIR, train_real
        try:
            m = train_real(a.folder)
        except ValueError as err:
            raise SystemExit(f"Cannot train: {err}")
        print(f"\nReal-data test -> Macro F1: {m['macro_f1']}  False-positive rate: {m['false_positive_rate']}")
        for name, row in m["per_class"].items():
            print(f"  {name:18s} recall {row['recall']}  precision {row['precision']}  test rows {int(row['support'])}")
        print(f"Saved to {REAL_DIR}. Start the app and open the Model page.")
    elif a.cmd == "retrain":
        from .realdata import REAL_DIR
        from .retrain import retrain
        try:
            r = retrain(a.file, REAL_DIR if a.real else model.MODEL_DIR, a.dry_run, a.force)
        except (ValueError, OSError) as err:
            raise SystemExit(f"Cannot retrain: {err}")
        print(f"\nAdded {r['rows_added']:,} flows; judged on {r['held_out']:,} later flows set aside.")
        print(f"{'':20s}{'before':>10s}{'after':>10s}")
        print(f"{'macro F1':20s}{r['before']['macro_f1']:>10}{r['after']['macro_f1']:>10}")
        print(f"{'false alarms':20s}{r['before']['false_alarms']:>10}{r['after']['false_alarms']:>10}")
        for name, rec in r["before"]["recall"].items():
            print(f"{name + ' recall':20s}{rec:>10}{r['after']['recall'].get(name, 'n/a'):>10}")
        print(r["note"])
        print("Saved (the old model is kept with a .bak ending)." if r["saved"] else
              "NOT saved: the new model scored worse. Use --force to save anyway." if r["worse"] and not a.dry_run else
              "Dry run: nothing saved.")
    elif a.cmd == "calibrate":
        from .calibrate import calibrate
        from .realdata import REAL_DIR
        try:
            r = calibrate(a.file, REAL_DIR if a.real else model.MODEL_DIR, a.quantile, a.dry_run, a.force)
        except (ValueError, OSError) as err:
            raise SystemExit(f"Cannot calibrate: {err}")
        print(f"\nCalibrated on {r['flows_used']:,} normal flows; judged on {r['held_out']:,} later normal flows.")
        print(f"Normal flows wrongly flagged: {r['alert_rate_before']:.1%} before, {r['alert_rate_after']:.1%} after")
        if r["warning"]:
            print("\nWARNING: " + r["warning"])
        if r["review_file"]:
            print(f"Flows to review ({min(r['suspect']['flows'], 5000):,} most confident, with their line numbers in your file): {r['review_file']}")
        print(r["note"])
        print("Saved (the old model is kept with a .bak ending)." if r["saved"] else
              "NOT saved: the alert rate got worse. Use --force to save anyway." if r["worse"] and not a.dry_run else
              "Dry run: nothing saved.")
    elif a.cmd == "scan":
        result = analyse(model.Detector.load(), data.normalise(pd.read_csv(a.file)))
        print(result["summary"])
        if result["drift"]:
            print("Drift check:", result["drift"]["level"], "-", result["drift"]["message"])
        for inc in result["incidents"][:5]:
            print("\n" + analyst.report(inc))
    else:
        from .app import create_app
        port = getattr(a, "port", 8000)
        host = getattr(a, "host", os.getenv("CYBERHAWK_HOST", "127.0.0.1"))
        app = create_app(warm=True)
        print(f"CYBERHAWK running at http://127.0.0.1:{port}")
        app.run(host=host, port=port)


if __name__ == "__main__":
    main()
