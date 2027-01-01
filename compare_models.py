"""Random Forest or gradient boosting? Same data, same features, same time-ordered split.

    python compare_models.py data

Reads the CIC-IDS2017 folder like `train-real` does, changes nothing and saves no model. Both classifiers
see the same features and the same earlier-75% / later-25% split, and each is run with three seeds, so the
spread shows how much of a difference is just luck. Classifier only: the full detector also has the
anomaly detector on top. Writes compare_models_result.json.
"""
import json
import sys
import time

import numpy as np
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.metrics import f1_score
from sklearn.utils.class_weight import compute_sample_weight

from cyberhawk import model, realdata
from cyberhawk.data import CLASSES

SEEDS = (42, 43, 44)


def make(name, seed):
    if name == "Random Forest":
        return RandomForestClassifier(n_estimators=120, min_samples_leaf=3, random_state=seed,
                                      class_weight="balanced_subsample", n_jobs=-1)
    return HistGradientBoostingClassifier(max_iter=200, learning_rate=0.1, early_stopping=False, random_state=seed)


def one_run(name, seed, xt, yt, xe, ye):
    clf = make(name, seed)
    start = time.time()
    if name == "Random Forest":
        clf.fit(xt, yt)
    else:  # no class_weight option in older scikit-learn, so weight the rows the same way
        clf.fit(xt, yt, sample_weight=compute_sample_weight("balanced", yt))
    fit_s = time.time() - start
    start = time.time()
    pred = clf.predict(xe)
    pred_s = time.time() - start
    labels = [c for c in CLASSES if c in set(ye)]
    benign = ye == "benign"
    return {"macro_f1": float(f1_score(ye, pred, labels=labels, average="macro", zero_division=0)),
            "false_alarms": float((pred[benign] != "benign").mean()),
            "recall": {c: float((pred[ye == c] == c).mean()) for c in labels if c != "benign"},
            "fit_seconds": fit_s, "predict_seconds": pred_s}


def summarise(runs):
    def mean_sd(values):
        return {"mean": round(float(np.mean(values)), 4), "sd": round(float(np.std(values)), 4)}
    out = {"macro_f1": mean_sd([r["macro_f1"] for r in runs]),
           "false_alarms": mean_sd([r["false_alarms"] for r in runs]),
           "fit_seconds": round(float(np.mean([r["fit_seconds"] for r in runs])), 1),
           "predict_seconds": round(float(np.mean([r["predict_seconds"] for r in runs])), 2), "recall": {}}
    for c in runs[0]["recall"]:
        out["recall"][c] = mean_sd([r["recall"][c] for r in runs])
    return out


def run(train, test, out="compare_models_result.json", seeds=SEEDS):
    xt, xe = model.features(train), model.features(test)
    yt, ye = train["label"].to_numpy(), test["label"].to_numpy()
    result = {"train_rows": int(len(train)), "test_rows": int(len(test)), "seeds": list(seeds)}
    for name in ("Random Forest", "Gradient boosting"):
        print(f"Running {name} ...", flush=True)
        result[name] = summarise([one_run(name, s, xt, yt, xe, ye) for s in seeds])
    with open(out, "w") as f:
        json.dump(result, f, indent=2)
    return result


if __name__ == "__main__":
    try:
        train, test = realdata.load_folder(sys.argv[1] if len(sys.argv) > 1 else "data")
        r = run(train, test)
    except (ValueError, OSError) as err:
        raise SystemExit(f"Cannot run: {err}")
    print(f"\nTrained on {r['train_rows']:,} earlier flows, tested on {r['test_rows']:,} later ones. "
          f"Mean +/- spread over {len(r['seeds'])} seeds.\n")
    names = ("Random Forest", "Gradient boosting")
    print(f"{'':24s}{names[0]:>22s}{names[1]:>22s}")
    fmt = lambda d: f"{d['mean']:.3f} +/- {d['sd']:.3f}"
    print(f"{'macro F1':24s}{fmt(r[names[0]]['macro_f1']):>22s}{fmt(r[names[1]]['macro_f1']):>22s}")
    print(f"{'false alarms':24s}{fmt(r[names[0]]['false_alarms']):>22s}{fmt(r[names[1]]['false_alarms']):>22s}")
    for c in r[names[0]]["recall"]:
        print(f"{c + ' recall':24s}{fmt(r[names[0]]['recall'][c]):>22s}{fmt(r[names[1]]['recall'][c]):>22s}")
    print(f"{'training time (s)':24s}{r[names[0]]['fit_seconds']:>22}{r[names[1]]['fit_seconds']:>22}")
    print(f"{'prediction time (s)':24s}{r[names[0]]['predict_seconds']:>22}{r[names[1]]['predict_seconds']:>22}")
    print("\nSaved compare_models_result.json (no model was saved or changed)")
