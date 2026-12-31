"""Does the pipeline work on UNSW-NB15 itself? Train on its earlier flows, test on its later flows.

    python unsw_within.py data_unsw

Compare with cross_dataset.py: if this scores well and the cross-dataset run does not, the gap is dataset shift,
not a broken loader. Writes unsw_within_result.json. UNSW attack types other than Reconnaissance and DoS are
grouped into one class, "other_attack", so only "flagged as anything" is meaningful for them.
"""
import json
import sys

from cyberhawk import model, unsw


def score(train, test, windows):
    det = model.Detector(windows).fit(train)
    pred = det.predict(det.prepare(test))["label"].to_numpy()
    test = test.assign(pred=pred)
    flagged = test["pred"] != "benign"
    normal = test["category"] == "normal"
    out = {"false_alarm_rate_on_normal": round(float(flagged[normal].mean()), 4),
           "attack_flagged_as_anything": round(float(flagged[~normal].mean()), 4), "per_category": {}}
    for name, g in test[~normal].groupby("category"):
        e = {"rows": int(len(g)), "flagged_as_anything": round(float((g["pred"] != "benign").mean()), 4)}
        if name in unsw.SAME:
            e["recall_exact_class"] = round(float((g["pred"] == unsw.SAME[name]).mean()), 4)
        out["per_category"][name] = e
    return out


def run(folder, out="unsw_within_result.json", cap=30000):
    df = unsw.load_folder(folder, cap)
    train, test = model.split_by_time(df)
    result = {"train_rows": int(len(train)), "test_rows": int(len(test)),
              "with_timing_features": score(train, test, True), "without_timing_features": score(train, test, False)}
    with open(out, "w") as f:
        json.dump(result, f, indent=2)
    return result


if __name__ == "__main__":
    try:
        r = run(sys.argv[1] if len(sys.argv) > 1 else "data_unsw")
    except (ValueError, OSError) as err:
        raise SystemExit(f"Cannot run: {err}")
    print(f"\nTrained on {r['train_rows']:,} earlier UNSW flows, tested on {r['test_rows']:,} later ones.")
    for key, title in (("with_timing_features", "WITH 5-minute timing features"),
                       ("without_timing_features", "WITHOUT timing features")):
        s = r[key]
        print(f"\n{title}\n  False alarms on normal traffic: {s['false_alarm_rate_on_normal']:.1%}")
        print(f"  Attack flows flagged as anything: {s['attack_flagged_as_anything']:.1%}")
        for name, e in s["per_category"].items():
            line = f"    {name:15s} rows {e['rows']:6d}  flagged {e['flagged_as_anything']:.1%}"
            if "recall_exact_class" in e:
                line += f"  exact-class recall {e['recall_exact_class']:.1%}"
            print(line)
    print("\nSaved unsw_within_result.json")
