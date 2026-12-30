# CYBERHAWK v7.1

AI-powered, offline network threat detection: Random Forest + Isolation Forest, MITRE ATT&CK mapping, explainable incidents, a SOC-style dashboard, PDF reports, a fact-checked local AI analyst (Ollama), a drift monitor and a retrain command.

## Highlights
- **Drift monitor and retraining:** botnet traffic scored 0% recall on real CIC-IDS2017 data because its behaviour drifted. Retraining on later labelled flows brought it to 100% on the flows set aside (optimistic: they sit right next to the retraining flows). The dashboard now warns when traffic differs from the training data.
- **Blocklist export** (txt, Windows netsh, iptables). Review before use.
- **Docker:** `docker build -t cyberhawk .` then `docker run -p 127.0.0.1:8000:8000 cyberhawk`
- **Streaming AI answers**, PDF incident reports, 55 automated tests.

## Run
Windows: double-click `run_windows.bat`. Otherwise `pip install -r requirements.txt` then `python -m cyberhawk serve` and open http://127.0.0.1:8000.

## Honest limits
It is a learning and portfolio project, not a production security tool. Scores come from a 2017 lab benchmark and synthetic data. See the README for details.
