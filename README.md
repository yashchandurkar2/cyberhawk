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

### Alerts (v7.2, optional)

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
- The newest 100 scans are kept. Every bug found while hardening has a regression test (59 tests).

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
