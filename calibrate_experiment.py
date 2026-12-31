"""Does calibrating on a new network's normal traffic fix the cross-dataset failure?

    python calibrate_experiment.py data_unsw

Uses the saved CIC-IDS2017 model. The earlier half of UNSW-NB15's normal flows calibrates the anomaly detector;
the later half of everything is the test. Compares: original model, calibrated (99%), calibrated (95%).
Writes calibrate_experiment_result.json. The classifier is not changed, so attacks are mostly caught by the
anomaly detector only; the numbers show how much that helps.
"""
import json
import sys

from sklearn.metrics import roc_auc_score

from cyberhawk import model, unsw
from cyberhawk.realdata import REAL_DIR


def score(detector, test):
    pred = detector.predict(test)["label"].to_numpy()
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


def run(folder, out="calibrate_experiment_result.json", cap=30000, detector=None):
    detector = detector or model.Detector.load(REAL_DIR)
    df = unsw.load_folder(folder, cap)
    early, test = model.split_by_time(df, 0.5)
    normal_early = early[early["category"] == "normal"]
    result = {"calibration_flows": int(len(normal_early)), "test_rows": int(len(test)),
              "original_model": score(detector, test)}
    for q in (0.99, 0.95):
        result[f"calibrated_{int(q * 100)}"] = score(detector.calibrate(normal_early, q), test)
    # threshold-free view: how well does the anomaly score alone separate attacks from normal flows?
    is_attack = (test["category"] != "normal").to_numpy()
    calibrated = detector.calibrate(normal_early, 0.99)
    result["anomaly_auc"] = {
        "original_model": round(float(roc_auc_score(is_attack, detector.predict(test)["anomaly_score"])), 3),
        "calibrated": round(float(roc_auc_score(is_attack, calibrated.predict(test)["anomaly_score"])), 3)}
    # the alert line is a trade-off: stricter lines catch more attacks and raise more false alarms
    result["alert_line_sweep"] = {}
    for q in (0.90, 0.95, 0.97, 0.99, 0.999):
        s = score(detector.calibrate(normal_early, q), test)
        result["alert_line_sweep"][str(q)] = {"false_alarms": s["false_alarm_rate_on_normal"],
                                              "attacks_flagged": s["attack_flagged_as_anything"]}
    with open(out, "w") as f:
        json.dump(result, f, indent=2)
    return result


if __name__ == "__main__":
    try:
        r = run(sys.argv[1] if len(sys.argv) > 1 else "data_unsw")
    except (ValueError, OSError) as err:
        raise SystemExit(f"Cannot run: {err}")
    print(f"\nCalibrated on {r['calibration_flows']:,} early normal UNSW flows; tested on {r['test_rows']:,} later flows.")
    for key, title in (("original_model", "ORIGINAL CIC-IDS2017 model"), ("calibrated_99", "CALIBRATED (99%)"),
                       ("calibrated_95", "CALIBRATED (95%)")):
        s = r[key]
        print(f"\n{title}\n  False alarms on normal traffic: {s['false_alarm_rate_on_normal']:.1%}")
        print(f"  Attack flows flagged as anything: {s['attack_flagged_as_anything']:.1%}")
        for name, e in s["per_category"].items():
            line = f"    {name:15s} rows {e['rows']:6d}  flagged {e['flagged_as_anything']:.1%}"
            if "recall_exact_class" in e:
                line += f"  exact-class recall {e['recall_exact_class']:.1%}"
            print(line)
    print(f"\nHow well the anomaly score alone separates attacks from normal (0.5 = no better than chance, 1.0 = perfect):")
    print(f"  original model {r['anomaly_auc']['original_model']}   calibrated {r['anomaly_auc']['calibrated']}")
    print("\nAlert line (share of normal flows allowed below it) -> false alarms / attacks flagged")
    for q, s in r["alert_line_sweep"].items():
        print(f"  {q:>6s}  {s['false_alarms']:.1%} / {s['attacks_flagged']:.1%}")
    print("\nSaved calibrate_experiment_result.json")
