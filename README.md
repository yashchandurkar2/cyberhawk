<p align="center"><img src="docs/banner.svg" alt="CYBERHAWK animated waveform banner" width="100%"></p>

# CYBERHAWK
**AI-Powered Cybersecurity Intelligence & Threat Detection Platform**
*Detect. Analyze. Understand. Defend.*

CYBERHAWK reads network-flow records (CSV), flags suspicious ones, groups them into incidents, explains each
verdict, maps it to MITRE ATT&CK and suggests a response. It is free, runs locally and is a learning and
portfolio project, not a production security tool.

![Overview dashboard, running on synthetic demo traffic](docs/overview.png)
![Incident explanation, running on synthetic demo traffic](docs/incidents.png)

*Screenshots show synthetic demo traffic.*

## Features
- Random Forest for known attack classes and an Isolation Forest for unfamiliar traffic
- 5-minute behaviour features that only look at each flow's past
- Per-incident explanation: which values drove the verdict
- Dashboard with timeline, network map, incident status tracking, asset view and CSV export
- AI analyst: a local language model (Ollama) answers questions and writes summaries from the scan evidence; falls back to built-in rules if Ollama is not available

    CSV -> validation -> flow + timing features -> models -> incidents -> SQLite -> Flask API -> dashboard

## Run
Windows: double-click `run_windows.bat`. Otherwise:

    pip install -r requirements.txt
    python -m cyberhawk serve        # open http://127.0.0.1:8000

The first start trains a demo model on synthetic data. Click **Scan demo traffic**.

## Results on CIC-IDS2017
Up to 15,000 flows per class per capture file. Within each file and class, the earlier 75% trains and the later
25% tests. Macro F1 **0.800**, false-positive rate **0.9%**.

| Class | Recall | Precision | Test flows |
|---|---|---|---|
| Benign | 99.1% | 97.3% | 30,000 |
| Port scan | 99.6% | 100% | 3,750 |
| Brute force | 91.6% | 99.2% | 3,834 |
| DoS / DDoS | 99.6% | 99.3% | 7,500 |
| Botnet | **0%** | 0% | 491 |
| Infiltration (shown as data exfiltration) | 77.8% | 100% | 9 (too few to judge) |

**Attack types left out of training** (share of their flows still flagged): port scan 0%, brute force 4%,
DoS 40%, botnet 0%, infiltration 89% (9 flows). The detector mostly recognises only what it has learned.

**Timing features did not help here:** macro F1 was 0.806 without them and 0.800 with them.

### Finding: botnet detection failed when behaviour drifted
All 491 later botnet flows were labelled normal. They used the same port (8080) as the training flows but differed
in other ways:

| Median | Earlier (train) | Later (test) |
|---|---|---|
| Flow duration | 0.05 s | 1.01 s |
| Bytes sent | 6 | 0 |
| Flows from the source in 5 min | 125 | 53 |
| Timing variation | 1.0 | 0.5 |

As a diagnostic, a model trained on a random mix of the botnet capture file alone caught 99.8% of its held-out
botnet flows. That is not a like-for-like comparison, and random splits put near-identical flows on both sides,
so it is not a performance claim. It does suggest the later pattern is learnable once examples have been seen.

### Drift monitor and retraining (v7)

The botnet result above is concept drift: the later botnet flows behaved differently from the earlier ones. In `experiment_botnet.py` no feature choice fixed it (botnet recall stayed between 0% and 6%), but when the model was retrained with a little more recent data, botnet recall reached 98-100%. That test is optimistic (the new flows sit right next to the test flows), so read it as "learnable", not as a forecast.

**Real-data retraining check.** The later 25% of the botnet capture was cut out and used as "new" labelled data (`retrain ... --real --dry-run`, nothing saved). On the later flows set aside for judging (about 120 botnet flows), botnet recall went from 0.0% to 100% and false alarms on normal traffic from 1.35% to 0.96%. The set-aside flows sit right after the retraining flows, so this is optimistic for repetitive traffic: it shows the new behaviour is learnable, not what a live network would see.

So CYBERHAWK now warns and lets you retrain:

- **Drift check.** Each scan is compared with the traffic the model was trained on (population stability index on each feature). The dashboard and the PDF report show a warning when it is moderate or high. This tells you traffic changed, not that the model is wrong, and a file with a very different attack mix can also trigger it.
- **Retrain.** `python -m cyberhawk retrain newflows.csv` adds new *labelled* flows (CIC-IDS2017 or native columns) to the saved training data, keeps the later 30% of the new file out, and prints before/after scores on those flows. The new model is saved only if it is not clearly worse (`--force` overrides, `--dry-run` only reports). The old model is kept with a `.bak` ending. Use `--real` for the real-data model.
- Models trained before v7 have no saved training data or drift profile. Run `python -m cyberhawk train` (demo model) or `python -m cyberhawk train-real data` once to get them.

### Cross-dataset test (v7.3)

The real model is trained on CIC-IDS2017. Two scripts test it against UNSW-NB15, a different lab capture with different attack types. Put the raw UNSW-NB15 CSV files (`UNSW-NB15_1.csv` ... `_4.csv`, or a single `UNSW-NB15.csv`, with or without a header row) in `data_unsw`. The "training-set" and "testing-set" files cannot be used: they have no IP addresses or times.

    python cross_dataset.py data_unsw     # CIC-IDS2017 model, tested on UNSW-NB15
    python unsw_within.py data_unsw       # trained and tested on UNSW-NB15 itself (earlier 75% / later 25%)

Results on one UNSW-NB15 file (52,215 flows sampled; 30,000 normal):

| | Normal flows wrongly flagged | Attack flows flagged as anything | Port scan / DoS exact class |
|---|---|---|---|
| CIC-IDS2017 model on UNSW (cross-dataset) | 68.8% | 11.5% | 0.0% / 0.0% |
| Trained on UNSW, tested on later UNSW flows | 1.3% | 96.8% | 86.6% / 6.2% |

What it means: the pipeline and loader work (the second row), but a model trained on one lab's traffic does not carry over to another's. Almost everything flagged in the cross-dataset run was "unknown anomaly", which means the anomaly detector reacted to traffic that looks different from its training data, not to attacks. The drift monitor reported "high" for this run. The fix is the one already built: retrain on traffic from the environment you want to protect.

Limits, stated plainly:
- UNSW-NB15 has no TCP flag counts, so SYN/ACK/RST are estimated from the connection state. This lowers the cross-dataset score by an unknown amount.
- The second row is optimistic: one file, a short time span, a later slice of the same capture, and small classes (worms 3 flows, backdoor 23).
- DoS exact-class recall is low because UNSW DoS flows look like its other attack types; only "flagged as anything" is meaningful for them.
- These are lab datasets with generated attacks, not production traffic.

## Calibration (v7.4)

A model trained on one network over-reacts to another (see the cross-dataset test). Calibration re-learns what "normal" looks like from normal traffic on your own network. No attack labels are needed.

    python -m cyberhawk calibrate my_normal_flows.csv --real --dry-run
    python -m cyberhawk calibrate my_normal_flows.csv --real

- The file must hold normal traffic only. If it has a label column, only the benign rows are used.
- Only the anomaly detector, its alert line, the "normal" values used in explanations and the drift profile change. The classifier does not.
- The later 30% of the flows are set aside to check the result. It refuses to save if the alert rate got worse (override with `--force`), and keeps the old model with a `.bak` ending.
- `retrain` starts from the saved training data, so it replaces a calibration.
- The file you give it decides what counts as normal. If it contains an attack, the model learns to ignore it. Before saving, calibrate counts how many of the "normal" flows the current classifier already calls an attack and prints a warning above 5%. It also writes those flows (up to 5,000, most confident first, with their line numbers in your file) to `<yourfile>_review.csv`, so you can look at them before deciding. That is a hint, not proof: use traffic from a period you have reviewed or know to be clean.
- Calibration cannot teach the model new attacks. It only reduces false alarms caused by traffic that looks unfamiliar.

`python calibrate_experiment.py data_unsw` tests it on UNSW-NB15: the earlier half of UNSW's normal flows (15,000) calibrates the CIC-IDS2017 model, and the later half of everything (26,106 flows) is the test.

| | Normal flows wrongly flagged | Attack flows flagged as anything |
|---|---|---|
| Original CIC-IDS2017 model | 71.4% | 9.8% |
| Calibrated, alert line at 99% | 1.2% | 1.8% |
| Calibrated, alert line at 95% | 3.8% | 58.5% |

Alert line sweep on the same test (the line is the share of calibration-set normal flows allowed below it):

| Alert line | Normal flows wrongly flagged | Attack flows flagged |
|---|---|---|
| 90% | 9.8% | 97.9% |
| 95% | 3.8% | 58.5% |
| 97% | 3.0% | 15.6% |
| 99% | 1.2% | 1.8% |
| 99.9% | 0.1% | 0.0% |

Threshold-free view: how well the anomaly score alone separates attacks from normal flows (0.5 = chance, 1.0 = perfect). The original CIC-IDS2017 model scored 0.273, worse than chance: on UNSW its anomaly score rated attacks as more normal than normal traffic. After calibration it scores 0.956.

What it means: calibration does what it is for. False alarms fall from 71.4% to a few percent. Attack detection depends on where the alert line is set. At the 99% line almost no attacks are flagged (1.8%, about the same as the false alarm rate); at the 95% line 58.5% are flagged for 3.8% false alarms. The score separates attacks well (0.956), but the useful alert line sits where false alarms are several percent: the 90% line catches 97.9% of attacks at 9.8% false alarms. In a real network where attacks are rare, that many false alarms would bury the real alerts (with 1% attacks, roughly 9 in 10 alerts would be false), so this is a trade-off to choose on your own network, not a solved problem. The lines were not tuned in advance, so treat the best rows as optimistic. The classifier is unchanged, so port scans and DoS are still not named correctly (0% exact-class recall): flagged flows are labelled "unknown anomaly". Retraining on labelled UNSW flows (see above) is what gives named attacks.

Limits: one UNSW file; TCP flags estimated; calibration and test flows come from the same capture, which is the intended use (calibrating on your own network) but flatters the result; lab data.

## Model comparison (v7.4.2)

`python compare_models.py data` compares the Random Forest with gradient boosting (scikit-learn's `HistGradientBoostingClassifier`) on the CIC-IDS2017 files: same features, same earlier-75% / later-25% split, three seeds each, so the spread shows how much of a difference is luck. It compares the classifiers only (the full detector adds the anomaly detector) and changes or saves no model. Results are written to `compare_models_result.json`.

Result on the CIC-IDS2017 files (136,760 training flows, 45,584 later test flows; three seeds, which gave identical scores because neither model has random steps that matter here):

| | Random Forest | Gradient boosting |
|---|---|---|
| Macro F1 | 0.801 | 0.827 |
| False alarms on normal traffic | 0.2% | 0.0% |
| Port scan / DoS / brute force recall | 99.6% / 99.7% / 91.6% | 98.5% / 99.9% / 91.6% |
| Botnet recall | 0.0% | 1.4% |
| Data exfiltration recall | 77.8% | 100% |
| Training time | 8 s | 26 s |

Gradient boosting is not a clear win, so the Random Forest stays. The macro F1 gap comes almost entirely from data exfiltration, which has only 9 test flows: 7 correct against 9 is a difference of two flows. Botnet recall stays near zero for both, which fits the earlier finding that the botnet miss is drift between earlier and later traffic, not the choice of model. The seed spread does not measure test-set luck, so small classes deserve little weight. The one difference on a large class is false alarms (about 0.2% against near zero on 30,000 normal flows), and it does not justify re-checking the explanations, drift profile, retraining and calibration for a different model.


## Alerts (v7.2, optional)

Off by default. If you set environment variables, CYBERHAWK sends a short message after each scan that has new Critical incidents (severity, threat name, source IP, flow count; no file name, no raw evidence). Turning it on means that text leaves your computer, so the app is no longer fully offline. Secrets are only read from environment variables and are never stored or shown; a failed send never breaks a scan.

Telegram (PowerShell, same window you start the server from):

    $env:CYBERHAWK_TELEGRAM_TOKEN = "<token from @BotFather>"
    $env:CYBERHAWK_TELEGRAM_CHAT  = "<your chat id>"

Email (SMTP with STARTTLS, for Gmail use an app password):

    $env:CYBERHAWK_SMTP_HOST = "smtp.gmail.com"
    $env:CYBERHAWK_SMTP_USER = "you@gmail.com"
    $env:CYBERHAWK_SMTP_PASSWORD = "<app password>"
    $env:CYBERHAWK_ALERT_TO = "you@gmail.com"

Optional: `CYBERHAWK_ALERT_MIN` (Critical, High, Medium, Low; default Critical). The Model page shows the status and has a "Send test alert" button.

## Blocklist export (v7.1)

Press **Blocklist** after a scan, or open `/api/scans/<id>/blocklist.txt?min=High&format=txt` (`min`: Critical, High, Medium, Low; `format`: `txt`, `netsh` for Windows firewall commands, `iptables`). It lists the source addresses of incidents at or above that severity, with the threat and incident numbers as comments. Loopback and special addresses are never listed, and incidents you marked "False alarm" are left out. These are model predictions: review every line, and remember that blocking an internal machine isolates it rather than stopping an outside attacker. The commands are text for you to read and run yourself, never run by the app.

### Docker (v7.1)

```
docker build -t cyberhawk .
docker run -p 127.0.0.1:8000:8000 cyberhawk
```

Open http://127.0.0.1:8000. Publish the port on 127.0.0.1 as shown, because the dashboard has no login. The demo model is trained while the image is built. (The Dockerfile was written without a Docker install to test it on; if the build fails, please open an issue.)

### Streaming answers (v6.1)

The AI summary and the question box now show the model's words as it writes them, marked "draft, still being checked". When it finishes, the same checks as before run, and the checked answer (or the rule-based one) replaces the draft. A small model on a CPU still takes a while, but you can see it working.

### PDF report (v6)

After a scan, press **PDF report** on the dashboard (or open `/api/scans/<id>/report.pdf`). It has the totals, an activity chart, the attack stages seen, an incident table and the top 15 incidents with evidence and suggested actions. Needs `reportlab` (in `requirements.txt`).

### Limits and hardening (v5.1)

- Upload: `.csv` up to 20 MB and 100,000 rows. Comma, semicolon, tab and pipe separators are detected; a BOM is ignored.
- Columns the app computes itself (`predicted`, `risk`, window features...) are dropped from uploads; huge numbers are capped at 1e12.
- Large scans stay fast: the 1,000 highest-priority incidents are kept and only the top 300 get an explanation. A 100,000-row scan with 100,000 different sources takes about 6 seconds (it took roughly 15 minutes before).
- The newest 100 scans are kept. Every bug found while hardening has a regression test (68 tests).

### Limits of this evaluation
- Test flows come from the same attack sessions as training flows, only later.
- A lab benchmark from 2017 is not a real network today, and the test set has far more attacks than normal traffic would.
- Timestamps are coarse (minute-level in the file inspected), which weakens timing features.
- Web XSS, SQL injection and Heartbleed rows are excluded.
- Data came from a [third-party Hugging Face copy](https://huggingface.co/datasets/bvsam/cic-ids-2017).

## Local AI analyst (optional, free)
1. Install [Ollama](https://ollama.com), then run `setup_ollama.bat` (downloads `llama3.2:3b`, about 2 GB).
2. Restart the app. The Incidents page says when the model is ready. Set `CYBERHAWK_LLM` to use another model.

The model only receives a small evidence packet and runs on your own computer. Counts and priority order are computed
by code and given to it as facts; summaries and priority answers also show those facts under the AI text. An answer is
rejected, and the rule-based analyst answers instead, if it cites an unknown incident or address, pairs an incident
with the wrong address, uses a number that is not in the evidence, or (for summaries and "fix first" questions) leaves
out the computed count or first incident. Exact incident lookups never use the model.

These checks catch some errors, not all. With a 3B model, wording can still be vague or misleading, so treat AI text
as a draft and check it against the incident table. In a test run it once recommended the wrong incident type first.

## Reproduce
Windows: run `run_windows.bat` once, then `get_data.bat` (downloads the data and trains). Otherwise:

    pip install "pyarrow>=26"
    python get_data.py
    python -m cyberhawk train-real data
    python diagnose_botnet.py

Dataset: I. Sharafaldin, A. Habibi Lashkari and A. Ghorbani, "Toward Generating a New Intrusion Detection Dataset
and Intrusion Traffic Characterization", ICISSP 2018. [Official page](https://www.unb.ca/cic/datasets/ids-2017.html).

## Other commands
    python -m cyberhawk train                                   # retrain the demo model
    python -m cyberhawk scan sample_data/sample_flows.csv
    python -m pytest

## Security notes
No login: keep it on your own computer. Only load model files you trained yourself.
