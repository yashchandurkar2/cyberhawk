"""Does a scan look like the traffic the model learned from? (population stability index per feature)"""
import numpy as np

from .windows import WINDOW

BINS = 10
MIN_FLOWS = 200
MODERATE, HIGH = 0.10, 0.25  # the usual PSI rules of thumb


def _share(values, edges):
    idx = np.searchsorted(edges, values, side="right")
    return np.bincount(idx, minlength=len(edges) + 1) / max(len(values), 1)


def build(x):
    """Remember where the training values fall (decile edges and the share in each slice)."""
    profile = {}
    for col in x.columns:
        v = x[col].to_numpy(float)
        edges = np.unique(np.quantile(v, np.linspace(0, 1, BINS + 1)[1:-1]))
        profile[col] = {"edges": edges.tolist(), "share": _share(v, edges).tolist()}
    return profile


def _psi(expected, actual, eps=1e-4):
    e, a = np.clip(expected, eps, None), np.clip(actual, eps, None)
    return float(((a - e) * np.log(a / e)).sum())


def compare(profile, x, labels):
    """None when the model has no profile (older models); otherwise a level, a score and the biggest shifts."""
    if not profile:
        return None
    if len(x) < MIN_FLOWS:
        return {"level": "unknown", "score": None, "top": [],
                "message": f"Need at least {MIN_FLOWS} flows to compare with the training data."}
    rows = []
    for col, p in profile.items():
        if col not in x or (col in WINDOW and x[col].nunique() == 1):  # no timing info in this file
            continue
        rows.append((_psi(np.array(p["share"]), _share(x[col].to_numpy(float), np.array(p["edges"]))), col))
    rows.sort(reverse=True)
    top = rows[:3]
    score = float(np.mean([s for s, _ in top])) if top else 0.0
    level = "high" if score > HIGH else "moderate" if score > MODERATE else "low"
    message = {"low": "This traffic looks like the data the model learned from.",
               "moderate": "This traffic differs somewhat from the data the model learned from.",
               "high": "This traffic differs a lot from the data the model learned from. Detection of some "
                       "attack types may be unreliable. Retrain with recent labelled data."}[level]
    return {"level": level, "score": round(score, 3), "message": message,
            "top": [{"feature": labels.get(c, c), "psi": round(s, 3)} for s, c in top]}
