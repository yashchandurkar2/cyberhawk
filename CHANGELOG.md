# Changelog

## 7.4.2
- `compare_models.py`: Random Forest against gradient boosting on CIC-IDS2017, three seeds, no model saved.

## 7.4.1
- `calibrate` writes the flows that look like attacks to `<file>_review.csv` (line numbers, addresses, predicted class, confidence) so they can be reviewed before the model is saved.

## 7.4.0
- `calibrate` command and `Detector.calibrate`: re-learn normal traffic on your own network (alert rate checked on later normal flows, backup, refuses if worse).
- `calibrate_experiment.py`: tests calibration on UNSW-NB15.

## 7.3.0
- Cross-dataset test: `cross_dataset.py` loads UNSW-NB15 and scores the CIC-IDS2017 model on it; `unsw_within.py` trains and tests on UNSW itself for comparison. Results and limits are in the README.

## 7.2.0
- Optional Telegram and email alerts for new Critical incidents (off by default, secrets from environment only, test button on the Model page).

## v7.1
- Blocklist export (txt, Windows netsh, iptables) from the dashboard or `/api/scans/<id>/blocklist.txt`
- Dockerfile for a one-command run
- `serve --host` / `CYBERHAWK_HOST` (default 127.0.0.1)

## v7.0
- Drift monitor: each scan is compared with the training data; warning on the dashboard and in the PDF
- `retrain` command with held-out before/after scores, backups and a refuse-if-worse guard
- `experiment_botnet.py`: six training variants compared on real CIC-IDS2017 data

## v6.1
- AI summary and questions stream word by word; same answer checks afterwards
- Summary rewrites a checked draft, so the small model has less room to invent numbers

## v6.0
- PDF incident report

## v5.1
- Hardening: bad uploads, huge values, delimiters, JSON errors, fast large scans, safe model files

## v5.0
- Local AI analyst (Ollama) with answer checks and a rule-based fallback

## v4.0
- Real CIC-IDS2017 data and Indian data

## v1.0 to v3.0
- Detector, dashboard, timeline, network map
