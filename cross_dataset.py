"""Train on CIC-IDS2017 (the saved real model), test on UNSW-NB15 it has never seen.

    python cross_dataset.py data_unsw

Prints honest numbers and writes cross_dataset_result.json. UNSW-NB15 has no TCP flag counts (they are
estimated from the connection state) and different attack types, so scores here are a lower bound.
"""
import json
import sys

from cyberhawk import model, unsw
from cyberhawk.realdata import REAL_DIR


def run(folder, out="cross_dataset_result.json", cap=30000):
    detector = model.Detector.load(REAL_DIR)
    df = unsw.load_folder(folder, cap)
    pred = detector.predict(df)["label"].to_numpy()
    df = df.assign(pred=pred)
    flagged = df["pred"] != "benign"
    normal = df["category"] == "normal"
    result = {
        "rows": int(len(df)),
        "false_alarm_rate_on_normal": round(float(flagged[normal].mean()), 4),
        "normal_rows": int(normal.sum()),
        "attack_flagged_as_anything": round(float(flagged[~normal].mean()), 4),
        "per_category": {},
        "drift": detector.drift(df),
        "note": "UNSW-NB15 has no TCP flag counts; SYN/ACK/RST are estimated from connection state.",
    }
    for name, g in df[~normal].groupby("category"):
        entry = {"rows": int(len(g)), "flagged_as_anything": round(float((g["pred"] != "benign").mean()), 4)}
        mapped = unsw.SAME.get(name)
        if mapped:
            entry["correct_class"] = mapped
            entry["recall_exact_class"] = round(float((g["pred"] == mapped).mean()), 4)
        entry["predicted_as"] = g["pred"].value_counts(normalize=True).round(3).head(3).to_dict()
        result["per_category"][name] = entry
    with open(out, "w") as f:
        json.dump(result, f, indent=2, default=str)
    return result


if __name__ == "__main__":
    folder = sys.argv[1] if len(sys.argv) > 1 else "data_unsw"
    try:
        r = run(folder)
    except (ValueError, OSError) as err:
        raise SystemExit(f"Cannot run: {err}")
    print(f"\nRows tested: {r['rows']:,}")
    print(f"False alarms on normal traffic ({r['normal_rows']:,} flows): {r['false_alarm_rate_on_normal']:.1%}")
    print(f"Attack flows flagged as anything: {r['attack_flagged_as_anything']:.1%}")
    for name, e in r["per_category"].items():
        line = f"  {name:15s} rows {e['rows']:6d}  flagged {e['flagged_as_anything']:.1%}"
        if "recall_exact_class" in e:
            line += f"  exact-class recall ({e['correct_class']}) {e['recall_exact_class']:.1%}"
        print(line, " -> mostly called", e["predicted_as"])
    d = r["drift"]
    if d:
        print("Drift vs training data:", d.get("level"), "| biggest shifts:",
              ", ".join(f"{x['feature']} ({x['psi']})" for x in d.get("top", [])))
    print("Saved cross_dataset_result.json")
