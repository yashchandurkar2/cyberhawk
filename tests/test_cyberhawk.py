import io
import json

import pandas as pd
import pytest

from cyberhawk import data, model
from cyberhawk.app import create_app
from cyberhawk.pipeline import analyse
from cyberhawk.realdata import train_real
from cyberhawk.windows import WINDOW, add_windows

H = {"X-CyberHawk": "1"}


@pytest.fixture(scope="module")
def folder(tmp_path_factory):
    d = tmp_path_factory.mktemp("m")
    model.train_synthetic(d, rows=8000)
    return d


@pytest.fixture()
def client(folder, tmp_path):
    return create_app(folder, tmp_path / "t.db").test_client()


def test_detects_known_attacks(folder):
    result = analyse(model.Detector.load(folder), data.normalise(data.generate(2000, seed=7, noise=0)))
    found = {i["type"] for i in result["incidents"]}
    assert set(data.CLASSES[1:]) <= found


def test_cic_columns_are_converted():
    row = {" " + k: 1 for k in data.CIC_MAP}
    row.update({" Flow Duration": 2_000_000, " Label": "PortScan"})
    df = data.normalise(pd.DataFrame([row]), require_label=True)
    assert df.duration_s[0] == 2 and df.label[0] == "port_scan"


def test_bad_input_rejected():
    with pytest.raises(ValueError):
        data.normalise(pd.DataFrame({"a": [1]}))


def test_hostile_ip_text_is_removed():
    df = data.generate(100)
    df["src_ip"] = "<script>alert(1)</script>"
    assert set(data.normalise(df).src_ip) == {"unknown"}


def test_api_flow(client):
    scan = client.post("/api/demo", headers=H).get_json()
    assert scan["summary"]["incidents"] > 0
    r = client.post(f"/api/scans/{scan['id']}/ask", headers=H, json={"question": "what first?"})
    assert "MITRE" in r.get_json()["answer"]
    csv = data.generate(300).drop(columns="label").to_csv(index=False).encode()
    r = client.post("/api/upload", headers=H, data={"file": (io.BytesIO(csv), "x.csv")})
    assert r.status_code == 200
    assert client.get("/api/metrics").status_code == 200


def test_api_protection(client):
    assert client.post("/api/demo").status_code == 403
    assert client.get("/api/health", headers={"Host": "evil.example"}).status_code == 400
    r = client.post("/api/upload", headers=H, data={"file": (io.BytesIO(b"a,b\n1,2"), "x.csv")})
    assert r.status_code == 400


def test_windows_only_look_backwards():
    df = data.generate(1000, seed=3)
    full = add_windows(df)
    half = add_windows(df.iloc[:500])
    pd.testing.assert_frame_equal(full.iloc[:500][WINDOW], half[WINDOW])


def test_clockwork_traffic_has_low_variation():
    df = pd.DataFrame({"src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "dst_port": 443,
                       "timestamp": [f"2026-01-01 00:00:{s:02d}" for s in range(0, 50, 5)]})
    out = add_windows(df)
    assert out.timing_variation.iloc[-1] < 0.01 and out.src_flows_5m.iloc[-1] == 10


def test_missing_time_is_neutral(folder):
    df = data.generate(300).drop(columns=["timestamp", "src_ip"])
    assert analyse(model.Detector.load(folder), data.normalise(df))["summary"]["flows"] == 300


def test_overview_and_status(client):
    scan = client.post("/api/demo", headers=H).get_json()
    assert sum(map(sum, scan["timeline"]["series"].values())) == scan["summary"]["alerts"]
    assert scan["assets"] and len(scan["tactics"]) == 5
    url = f"/api/scans/{scan['id']}/incidents/1/status"
    assert client.post(url, headers=H, json={"status": "Resolved"}).status_code == 200
    assert client.get(f"/api/scans/{scan['id']}").get_json()["incidents"][0]["status"] == "Resolved"
    assert client.post(url, headers=H, json={"status": "x"}).status_code == 400


def test_cic_clock_is_day_first_and_afternoon():
    row = {k: 1 for k in data.CIC_MAP}
    row.update({"Timestamp": "7/7/2017 3:30", "Label": "BENIGN"})
    other = dict(row, Timestamp="03/07/2017 08:55:58")
    out = data.normalise(pd.DataFrame([row, other]))
    assert list(out.timestamp) == ["2017-07-07 15:30:00", "2017-07-03 08:55:58"]


def test_train_on_cic_folder(tmp_path):
    names = {"benign": "BENIGN", "port_scan": "PortScan", "brute_force": "SSH-Patator", "dos": "DDoS",
             "botnet_beacon": "Bot", "data_exfiltration": "Infiltration"}
    df = data.generate(4000, seed=5)
    df["duration_s"] *= 1e6
    df["label"] = df["label"].map(names)
    df["timestamp"] = pd.to_datetime(df.timestamp, format="mixed").dt.strftime("%d/%m/%Y %H:%M")
    df = df.rename(columns={v: " " + k for k, v in data.CIC_MAP.items()}).drop(columns="kind")
    df.to_csv(tmp_path / "Friday.csv", index=False)
    m = train_real(tmp_path, tmp_path / "out")
    assert m["has_ip"] and set(m["per_class"]) == set(data.CLASSES)


# ---- v5 analyst (Ollama is replaced by a fake: no real model runs in tests)
from cyberhawk import analyst


def fake_ollama(monkeypatch, answer="Start with #1.", up=True, installed=True):
    def call(path, body=None, timeout=120):
        if not up:
            raise OSError("down")
        if path == "/api/tags":
            return {"models": [{"name": analyst.model_name()}] if installed else []}
        return {"message": {"content": answer}}
    monkeypatch.setattr(analyst, "_call", call)


def test_analyst_status_cases(monkeypatch):
    fake_ollama(monkeypatch, up=False)
    assert not analyst.status()["ready"] and "not running" in analyst.status()["message"]
    fake_ollama(monkeypatch, installed=False)
    assert "ollama pull" in analyst.status()["message"]
    fake_ollama(monkeypatch)
    assert analyst.status()["ready"]


def test_llm_answer_used_and_checked(client, monkeypatch):
    scan = client.post("/api/demo", headers=H).get_json()
    fake_ollama(monkeypatch, "Start with #1.")
    assert analyst.ask("what first?", scan)["engine"].startswith("Ollama")
    for bad in ("Look at #99999.", "   "):
        fake_ollama(monkeypatch, bad)
        r = analyst.ask("what first?", scan)
        assert r["engine"].startswith("offline (answer not used") and "MITRE" in r["answer"]


def test_offline_when_ollama_down(client, monkeypatch):
    scan = client.post("/api/demo", headers=H).get_json()
    fake_ollama(monkeypatch, up=False)
    assert analyst.ask("what first?", scan)["engine"] == "offline (Ollama is not reachable)"
    assert "flagged" in analyst.summarize(scan)["answer"]


def test_evidence_packet_has_no_free_text(client):
    scan = client.post("/api/demo", headers=H).get_json()
    packet = json.loads(analyst._evidence(scan))
    assert len(packet["incidents"]) <= 10 and "timestamp" not in json.dumps(packet)


def test_analyst_endpoints(client, monkeypatch):
    fake_ollama(monkeypatch, up=False)
    assert client.get("/api/analyst").get_json()["ready"] is False
    scan = client.post("/api/demo", headers=H).get_json()
    assert client.post(f"/api/scans/{scan['id']}/summary", headers=H).status_code == 200
    assert client.post("/api/scans/9999/summary", headers=H).status_code == 404


def test_wrong_pairing_unknown_address_and_timeout_are_caught(client, monkeypatch):
    scan = client.post("/api/demo", headers=H).get_json()
    inc = scan["incidents"]
    a, b = next((x, y) for x in inc for y in inc
                if x["source"] != y["source"] and x["source"] not in [y["source"], *y["targets"]])
    good = f"#{a['id']} comes from {a['source']}."
    wrong = f"- {a['source']} (source of incident #{a['id']} and #{b['id']})"
    for text, ok in [(good, True), (wrong, False), ("Look at 10.99.99.99.", False)]:
        fake_ollama(monkeypatch, text)
        assert analyst.ask("which machine?", scan)["engine"].startswith("Ollama") == ok

    def slow(path, body=None, timeout=0):
        raise TimeoutError("timed out")
    monkeypatch.setattr(analyst, "_call", slow)
    assert analyst.summarize(scan)["engine"] == "offline (the model took too long)"


def test_incident_lookup_and_totals(client, monkeypatch):
    scan = client.post("/api/demo", headers=H).get_json()
    fake_ollama(monkeypatch, "should not be used")
    r = analyst.ask("incident #1", scan)
    assert r["engine"].startswith("built-in") and "MITRE" in r["answer"]
    first = json.loads(analyst._evidence(scan))["incidents"][0]
    assert first["total_mb_sent_in_incident"] == round(scan["incidents"][0]["bytes_sent"] / 1e6, 2)


def test_invented_numbers_and_missing_facts_are_rejected(client, monkeypatch):
    scan = client.post("/api/demo", headers=H).get_json()
    sheet, line = analyst.facts(scan)
    first = scan["incidents"][0]
    ok = f"Start with #{first['id']} from {first['source']}, {first['flows']} flows."
    for text, expect in [(ok, True), (ok + " Also 7777 hosts.", False)]:
        fake_ollama(monkeypatch, text)
        assert analyst.ask("what should I fix first?", scan)["engine"].startswith("Ollama") == expect
    fake_ollama(monkeypatch, "Start with #1 first.")  # priority answer must name the computed first incident
    assert analyst.ask("what should I fix first?", scan)["answer"].endswith(line)
    fake_ollama(monkeypatch, "There are two incidents of concern.")
    r = analyst.summarize(scan)
    assert r["engine"].startswith("offline") and "left out" in r["engine"]
    fake_ollama(monkeypatch, f"There are {sheet['open_incidents']} open incidents. Start with #{first['id']}.")
    r = analyst.summarize(scan)
    assert r["engine"].startswith("Ollama") and "Checked facts" in r["answer"]


def test_rounded_numbers_are_accepted(client, monkeypatch):
    scan = client.post("/api/demo", headers=H).get_json()
    mb = analyst.facts(scan)[0]["largest_outbound"][0]["total_mb_sent"]
    analyst.check_numbers(f"About {round(mb, 1)} MB left the network.", scan)
    with pytest.raises(ValueError):
        analyst.check_numbers(f"About {mb + 50} MB left the network.", scan)


def test_facts_follow_status(client):
    scan = client.post("/api/demo", headers=H).get_json()
    before = analyst.facts(scan)[0]["open_incidents"]
    scan["incidents"][0]["status"] = "Resolved"
    assert analyst.facts(scan)[0]["open_incidents"] == before - 1


def test_invented_actions_rejected_and_plain_incident_wording_accepted(client, monkeypatch):
    scan = client.post("/api/demo", headers=H).get_json()
    n = analyst.facts(scan)[0]["open_incidents"]
    fake_ollama(monkeypatch, f"There are {n} open incidents. The botnet incidents are being monitored.")
    r = analyst.summarize(scan)
    assert r["engine"].startswith("offline") and "being monitored" in r["engine"]
    fake_ollama(monkeypatch, "Look at incident 1 first.")
    assert analyst.ask("what should I fix first?", scan)["engine"].startswith("Ollama")
    fake_ollama(monkeypatch, "Look at incident 100 first.")  # \b stops "#1" matching inside another number
    assert not analyst.ask("what should I fix first?", scan)["engine"].startswith("Ollama")


# ---- hardening regressions ----
GOOD = "duration_s,fwd_packets,bwd_packets,fwd_bytes,bwd_bytes,syn_count,ack_count,rst_count,dst_port\n"
ROW = "1,2,2,100,100,1,1,0,80\n"


def post(client, raw, name="x.csv"):
    return client.post("/api/upload", data={"file": (io.BytesIO(raw), name)}, headers=H,
                       content_type="multipart/form-data")


@pytest.mark.parametrize("raw", [b"", b"   \n", (GOOD).encode(), bytes(range(256)) * 20,
                                 b"<html><body>hi</body></html>"])
def test_bad_files_give_json_400(client, raw):
    r = post(client, raw)
    assert r.status_code == 400 and "error" in r.get_json()


@pytest.mark.parametrize("sep", [",", ";", "\t", "|"])
def test_other_delimiters_and_bom(client, sep):
    text = ("﻿" + GOOD + ROW * 3).replace(",", sep).encode("utf-8")
    assert post(client, text).status_code == 200


def test_huge_numbers_and_clashing_columns(client):
    head = GOOD.strip() + ",predicted,risk,confidence,src_flows_5m,anomaly_score\n"
    raw = (head + "1e300,2,2,1e300,100,1,1,0,80,x,y,z,9,q\n" * 3).encode()
    r = post(client, raw)
    assert r.status_code == 200, r.get_json()


def test_json_errors_for_404_and_413(folder, tmp_path):
    app = create_app(folder, tmp_path / "e.db")
    c = app.test_client()
    r = c.get("/api/nothing")
    assert r.status_code == 404 and r.get_json()["error"]
    app.config["MAX_CONTENT_LENGTH"] = 50
    r = post(c, (GOOD + ROW * 20).encode())
    assert r.status_code == 413 and "too large" in r.get_json()["error"]


def test_many_sources_is_fast_and_capped(folder, monkeypatch):
    import time
    from cyberhawk import pipeline
    monkeypatch.setattr(pipeline, "MAX_INCIDENTS", 40)
    monkeypatch.setattr(pipeline, "MAX_EXPLAINED", 10)
    df = data.generate(3000, seed=3, noise=0)
    df["src_ip"] = [f"10.{i // 250}.{i % 250}.1" for i in range(len(df))]
    t = time.time()
    res = analyse(model.Detector.load(folder), data.normalise(df))
    assert time.time() - t < 20
    s, inc = res["summary"], res["incidents"]
    assert s["incidents"] > 40 and s["incidents_kept"] == 40 and len(inc) == 40
    assert sum(i["explained"] for i in inc) <= 10 and inc[0]["explained"]
    assert all("_worst" not in i for i in inc)
    assert sum(a["as_source"] for a in res["assets"]) > 0 and res["timeline"]


def test_store_migrates_old_db_and_prunes(tmp_path, monkeypatch):
    import sqlite3
    from cyberhawk.store import Store
    p = tmp_path / "old.db"
    db = sqlite3.connect(p)
    db.execute("CREATE TABLE scans (id INTEGER PRIMARY KEY, name TEXT, created TEXT DEFAULT CURRENT_TIMESTAMP, result TEXT)")
    db.execute("INSERT INTO scans (name, result) VALUES ('old', ?)", (json.dumps({"summary": {"flows": 1}, "incidents": []}),))
    db.commit(); db.close()
    s = Store(p)
    assert s.history()[0]["flows"] == 1
    monkeypatch.setattr(Store, "KEEP", 3)
    for n in range(6):
        s.add(f"n{n}", {"summary": {"flows": n}, "incidents": []})
    assert len(s.history()) == 3 and s.history()[0]["flows"] == 5


def test_damaged_model_is_replaced_not_fatal(tmp_path, capsys):
    import shutil
    from cyberhawk import model as m
    d = tmp_path / "m"
    m.train_synthetic(d, rows=3000)
    for bad in (b"not a model", b""):
        (d / m.MODEL_FILE).write_bytes(bad)
        app = create_app(d, tmp_path / "d.db")
        assert app.test_client().get("/api/health").status_code == 200
        assert (d / (m.MODEL_FILE + ".damaged")).exists()


def test_damaged_or_missing_metrics_rebuild(tmp_path):
    from cyberhawk import model as m
    d = tmp_path / "m"
    m.train_synthetic(d, rows=3000)
    (d / "metrics.json").write_text("{broken")
    c = create_app(d, tmp_path / "d.db").test_client()
    assert c.get("/api/metrics").status_code == 200


def test_wrong_object_in_model_file_is_rejected(tmp_path):
    import joblib
    from cyberhawk import model as m
    joblib.dump({"a": 1}, tmp_path / m.MODEL_FILE)
    with pytest.raises(ValueError):
        m.Detector.load(tmp_path)


def test_save_leaves_no_temp_file(tmp_path):
    from cyberhawk import model as m
    m.train_synthetic(tmp_path, rows=3000)
    assert not list(tmp_path.glob("*.tmp"))


# ---- v6 PDF report ----
def test_pdf_report_downloads_and_is_a_pdf(client):
    scan = client.post("/api/demo", headers=H).get_json()
    r = client.get(f"/api/scans/{scan['id']}/report.pdf")
    assert r.status_code == 200 and r.mimetype == "application/pdf"
    assert r.data.startswith(b"%PDF") and len(r.data) > 5000
    assert client.get("/api/scans/9999/report.pdf").status_code == 404


def test_pdf_handles_empty_scan_and_hostile_text(folder):
    from cyberhawk import report
    quiet = analyse(model.Detector.load(folder), data.normalise(data.generate(300, seed=5, noise=0).query("label == 'benign'")))
    quiet.update(id=1, name="<b>x</b>&<script>", created="now")
    assert report.build_pdf(quiet).startswith(b"%PDF")
    busy = analyse(model.Detector.load(folder), data.normalise(data.generate(1500, seed=7, noise=0)))
    busy.update(id=2, name="a & b <i>", created="now")
    assert report.build_pdf(busy).startswith(b"%PDF")


# ---- v6.1 streaming answers ----
def fake_stream(monkeypatch, chunks=None, fail_after=None):
    def gen(path, body, timeout=0):
        assert body["stream"] is True
        for n, c in enumerate(chunks or []):
            if fail_after is not None and n == fail_after:
                raise OSError("down")
            yield c
    monkeypatch.setattr(analyst, "_stream_call", gen)


def read_stream(resp):
    return [json.loads(l) for l in resp.data.decode().splitlines() if l.strip()]


def good_summary(scan):
    sheet, _ = analyst.facts(scan)
    first = sheet["start_here_in_this_order"][0]["id"]
    return f"There are {sheet['open_incidents']} open incidents. Start with #{first}."


def test_streamed_summary_sends_pieces_then_a_checked_final(client, monkeypatch):
    scan = client.post("/api/demo", headers=H).get_json()
    text = good_summary(scan)
    fake_stream(monkeypatch, [text[:20], text[20:]])
    r = client.post(f"/api/scans/{scan['id']}/summary/stream", headers=H)
    assert r.status_code == 200 and r.mimetype == "application/x-ndjson"
    events = read_stream(r)
    assert [e["delta"] for e in events if "delta" in e] == [text[:20], text[20:]]
    final = events[-1]["final"]
    assert final["engine"].startswith("Ollama") and text in final["answer"] and "Checked facts" in final["answer"]


def test_streamed_bad_text_is_replaced_by_rules(client, monkeypatch):
    scan = client.post("/api/demo", headers=H).get_json()
    fake_stream(monkeypatch, ["Look at #999 from 8.8.8.8 first."])
    final = read_stream(client.post(f"/api/scans/{scan['id']}/summary/stream", headers=H))[-1]["final"]
    assert final["engine"].startswith("offline") and "flagged" in final["answer"]


def test_stream_that_breaks_midway_falls_back(client, monkeypatch):
    scan = client.post("/api/demo", headers=H).get_json()
    fake_stream(monkeypatch, ["half an ans", "wer"], fail_after=1)
    events = read_stream(client.post(f"/api/scans/{scan['id']}/summary/stream", headers=H))
    assert events[0] == {"delta": "half an ans"}
    assert events[-1]["final"]["engine"] == "offline (Ollama is not reachable)"


def test_streamed_ask_and_exact_lookup(client, monkeypatch):
    scan = client.post("/api/demo", headers=H).get_json()
    sid = scan["id"]
    first = analyst.facts(scan)[0]["start_here_in_this_order"][0]["id"]
    fake_stream(monkeypatch, [f"Start with #{first}."])
    r = client.post(f"/api/scans/{sid}/ask/stream", json={"question": "what should I fix first?"}, headers=H)
    assert read_stream(r)[-1]["final"]["engine"].startswith("Ollama")
    fake_stream(monkeypatch, ["must not be used"])
    r = client.post(f"/api/scans/{sid}/ask/stream", json={"question": "incident #1"}, headers=H)
    events = read_stream(r)
    assert len(events) == 1 and events[0]["final"]["engine"].startswith("built-in")
    assert client.post(f"/api/scans/{sid}/ask/stream", json={"question": " "}, headers=H).status_code == 400
    assert client.post(f"/api/scans/{sid}/ask/stream", json={"question": "x"}).status_code in (400, 403)


def test_summary_is_a_rewrite_of_the_checked_draft(client, monkeypatch):
    scan = client.post("/api/demo", headers=H).get_json()
    draft = analyst._summary_offline(scan)
    seen = {}

    def gen(path, body, timeout=0):
        seen["prompt"] = body["messages"][-1]["content"]
        yield "In short: " + draft
    monkeypatch.setattr(analyst, "_stream_call", gen)
    final = read_stream(client.post(f"/api/scans/{scan['id']}/summary/stream", headers=H))[-1]["final"]
    assert "DRAFT: " + draft in seen["prompt"] and final["engine"].startswith("Ollama")

    import re
    used = set(re.findall(r"\d+", draft)) | set(re.findall(r"\d+", str(scan["summary"])))
    wrong = next(str(n) for n in range(5000, 6000) if str(n) not in used)  # a number that is not in the evidence
    monkeypatch.setattr(analyst, "_stream_call", lambda p, b, timeout=0: iter(["In short: " + draft + f" About {wrong} more."]))
    final = read_stream(client.post(f"/api/scans/{scan['id']}/summary/stream", headers=H))[-1]["final"]
    assert final["engine"].startswith("offline") and wrong in final["engine"]


# ---- v7 drift monitor and retraining ----
def test_drift_low_for_same_kind_high_for_shifted_and_unknown_when_tiny(folder):
    det = model.Detector.load(folder)
    same = det.drift(data.normalise(data.generate(3000, seed=99, noise=0)))
    assert same["level"] == "low" and same["top"]
    shifted = data.normalise(data.generate(3000, seed=7, noise=0))
    shifted["duration_s"] *= 40
    shifted["fwd_bytes"] = 0
    hi = det.drift(shifted)
    assert hi["level"] == "high" and "Retrain" in hi["message"] and hi["top"][0]["psi"] > 1
    assert det.drift(data.normalise(data.generate(100, seed=3, noise=0)))["level"] == "unknown"


def test_drift_ignores_timing_columns_when_file_has_no_timing(folder):
    det = model.Detector.load(folder)
    df = data.normalise(data.generate(3000, seed=99, noise=0))
    df["src_ip"], df["timestamp"] = "unknown", ""
    assert det.drift(df)["level"] == "low"


def test_old_model_without_profile_gives_no_drift(folder):
    det = model.Detector.load(folder)
    del det.profile
    assert det.drift(data.normalise(data.generate(500, seed=3, noise=0))) is None


def test_scan_result_and_pdf_carry_the_drift_check(client):
    scan = client.post("/api/demo", headers=H).get_json()
    assert scan["drift"]["level"] in ("low", "moderate", "high", "unknown")
    from cyberhawk import report
    scan = {**scan, "drift": {"level": "high", "message": "differs <b>", "top": [{"feature": "Bytes sent", "psi": 3}]}}
    assert report.build_pdf({**scan, "id": 1, "name": "x", "created": "now"}).startswith(b"%PDF")


def _drifted_labelled_csv(path, seed):
    df = data.generate(4000, seed=seed, noise=0)
    bot = df.label == "botnet_beacon"
    df.loc[bot, "duration_s"] = df.loc[bot, "duration_s"] * 30 + 20  # the botnet changed its habits
    df.loc[bot, "fwd_bytes"] = 0
    df.loc[bot, "fwd_packets"] = 1
    df.to_csv(path, index=False)


def test_retrain_learns_the_new_pattern_keeps_backups_and_logs(tmp_path):
    from cyberhawk import retrain
    d = tmp_path / "m"
    model.train_synthetic(d, rows=6000)
    csv = tmp_path / "new.csv"
    _drifted_labelled_csv(csv, 21)
    dry = retrain.retrain(csv, d, dry_run=True)
    assert not dry["saved"] and not list(d.glob("*.bak-*"))
    r = retrain.retrain(csv, d)
    assert r["saved"] and r["after"]["recall"]["botnet_beacon"] > r["before"]["recall"]["botnet_beacon"] + 0.3
    assert list(d.glob("detector_v2.joblib.bak-*")) and list(d.glob("training_data.csv.gz.bak-*"))
    log = json.loads((d / "metrics.json").read_text())["retrains"]
    assert log[-1]["rows_added"] == r["rows_added"]
    assert len(retrain.load_training(d)) > 0 and not list(d.glob("*.tmp"))


def test_retrain_refuses_worse_model_and_bad_input(tmp_path, monkeypatch):
    from cyberhawk import retrain
    d = tmp_path / "m"
    model.train_synthetic(d, rows=6000)
    csv = tmp_path / "new.csv"
    _drifted_labelled_csv(csv, 22)
    real = retrain._score
    calls = []

    def rigged(det, df):  # make the "after" score look worse than "before"
        out = real(det, df)
        calls.append(1)
        if len(calls) == 2:
            out["macro_f1"] -= 0.2
        return out
    monkeypatch.setattr(retrain, "_score", rigged)
    r = retrain.retrain(csv, d)
    assert r["worse"] and not r["saved"] and not list(d.glob("*.bak-*"))
    calls.clear()
    assert retrain.retrain(csv, d, force=True)["saved"]
    tiny = tmp_path / "tiny.csv"
    data.generate(50, seed=1).to_csv(tiny, index=False)
    with pytest.raises(ValueError):
        retrain.retrain(tiny, d)
    (d / "training_data.csv.gz").unlink()
    with pytest.raises(ValueError, match="no saved training data"):
        retrain.retrain(csv, d)


# ---- v7.1 blocklist ----
def test_blocklist_formats_filters_and_errors(client):
    scan = client.post("/api/demo", headers=H).get_json()
    sid = scan["id"]
    r = client.get(f"/api/scans/{sid}/blocklist.txt")
    assert r.status_code == 200 and r.mimetype == "text/plain" and "attachment" in r.headers["Content-Disposition"]
    body = r.data.decode()
    ips = [l for l in body.splitlines() if l and not l.startswith("#")]
    high = {i["source"] for i in scan["incidents"] if i["severity"] in ("Critical", "High")}
    assert set(ips) == high and len(ips) == len(set(ips)) and "Review every line" in body
    low = client.get(f"/api/scans/{sid}/blocklist.txt?min=Low").data.decode()
    assert len([l for l in low.splitlines() if l and not l.startswith("#")]) >= len(ips)
    net = client.get(f"/api/scans/{sid}/blocklist.txt?format=netsh").data.decode()
    assert f'remoteip={sorted(high)[0]}' in net and "action=block" in net
    assert "iptables -A INPUT -s" in client.get(f"/api/scans/{sid}/blocklist.txt?format=iptables").data.decode()
    assert client.get(f"/api/scans/{sid}/blocklist.txt?min=Severe").status_code == 400
    assert client.get(f"/api/scans/{sid}/blocklist.txt?format=bat").status_code == 400
    assert client.get("/api/scans/9999/blocklist.txt").status_code == 404


def test_blocklist_skips_special_and_false_alarm_sources():
    from cyberhawk import blocklist
    inc = lambda i, src, sev, st="New": {"id": i, "source": src, "severity": sev, "name": "Port scan", "status": st}
    scan = {"id": 1, "incidents": [inc(1, "127.0.0.1", "Critical"), inc(2, "0.0.0.0", "Critical"),
                                   inc(3, "224.0.0.1", "Critical"), inc(4, "8.8.4.4", "Critical", "False alarm"),
                                   inc(5, "198.51.100.7", "High"), inc(6, "198.51.100.7", "Critical"),
                                   inc(7, "10.0.0.9", "Medium"), inc(8, "bad; rm -rf /", "Critical")]}
    out = blocklist.build(scan, "High")
    ips = [l for l in out.splitlines() if l and not l.startswith("#")]
    assert ips == ["198.51.100.7"] and "#5, #6" in out
    assert "10.0.0.9" not in out and "(internal)" in blocklist.build(scan, "Medium")
    assert "No addresses matched" in blocklist.build({"id": 2, "incidents": []})


# ---- v7.2 alerts ----
SECRETS = {"CYBERHAWK_TELEGRAM_TOKEN": "123:SECRET-TOKEN", "CYBERHAWK_TELEGRAM_CHAT": "42",
           "CYBERHAWK_SMTP_HOST": "smtp.example.com", "CYBERHAWK_SMTP_USER": "me@example.com",
           "CYBERHAWK_SMTP_PASSWORD": "hunter2-app-password", "CYBERHAWK_ALERT_TO": "boss@example.com"}


def set_env(monkeypatch, **extra):
    from cyberhawk import alerts
    for k in list(SECRETS) + ["CYBERHAWK_ALERT_MIN"]:
        monkeypatch.delenv(k, raising=False)
    for k, v in {**extra}.items():
        monkeypatch.setenv(k, v)
    alerts.last.update(when=None, results=[])


def test_alerts_off_by_default_and_never_break_a_scan(client, monkeypatch):
    from cyberhawk import alerts
    set_env(monkeypatch)
    assert alerts.channels() == [] and alerts.notify({"id": 1, "incidents": []}) == []
    assert client.post("/api/alerts/test", headers=H).status_code == 400
    assert client.get("/api/alerts").get_json()["channels"] == []
    client.application.config["ALERTS_SYNC"] = True
    assert client.post("/api/demo", headers=H).status_code == 200


def test_alert_text_filters_by_severity_and_status_and_hides_the_file_name():
    from cyberhawk import alerts
    inc = lambda i, sev, st="New": {"id": i, "severity": sev, "name": "Botnet beaconing", "source": f"10.0.0.{i}",
                                    "flows": 5, "status": st}
    scan = {"id": 7, "name": "secret_customer_traffic.csv",
            "incidents": [inc(1, "Critical"), inc(2, "High"), inc(3, "Critical", "False alarm"), inc(4, "Low")]}
    subject, text = alerts.compose(scan, "Critical")
    assert "1 Critical" in subject and "10.0.0.1" in text and "10.0.0.2" not in text and "10.0.0.3" not in text
    assert "secret_customer" not in text
    assert "2 " in alerts.compose(scan, "High")[0] or "1 High" in alerts.compose(scan, "High")[0]
    assert alerts.compose({"id": 8, "incidents": [inc(1, "Low")]}, "Critical") is None
    many = {"id": 9, "incidents": [inc(i, "Critical") for i in range(1, 30)]}
    assert "and 21 more" in alerts.compose(many)[1]


def test_sends_to_configured_channels_and_scrubs_secrets(client, monkeypatch):
    from cyberhawk import alerts
    set_env(monkeypatch, **SECRETS)
    sent = {}

    def fake_open(req, timeout=0):
        sent["url"], sent["body"] = req.full_url, req.data.decode()
        raise OSError("failed calling " + req.full_url)  # error text would contain the token
    monkeypatch.setattr(alerts.urllib.request, "urlopen", fake_open)

    class FakeSMTP:
        def __init__(self, host, port, timeout=0): sent["smtp"] = (host, port)
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def starttls(self, context=None): sent["tls"] = True
        def login(self, user, pw): sent["login"] = (user, pw)
        def send_message(self, msg): sent["mail"] = (msg["To"], msg["Subject"], msg.get_content())
    monkeypatch.setattr(alerts.smtplib, "SMTP", FakeSMTP)
    assert alerts.channels() == ["Telegram", "Email"]
    r = client.post("/api/alerts/test", headers=H).get_json()["results"]
    assert [x["channel"] for x in r] == ["Telegram", "Email"]
    assert not r[0]["ok"] and "SECRET-TOKEN" not in r[0]["error"] and "***" in r[0]["error"]
    assert r[1]["ok"] and sent["tls"] and sent["mail"][0] == "boss@example.com" and sent["smtp"] == ("smtp.example.com", 587)
    status = client.get("/api/alerts").get_data(as_text=True)
    assert "SECRET-TOKEN" not in status and "hunter2" not in status
    assert '"chat_id": "42"' in sent["body"]


def test_scan_triggers_alert_only_for_new_critical(client, monkeypatch):
    from cyberhawk import alerts
    set_env(monkeypatch, CYBERHAWK_TELEGRAM_TOKEN="1:abc", CYBERHAWK_TELEGRAM_CHAT="9")
    bodies = []

    class Resp:
        status = 200
        def __enter__(self): return self
        def __exit__(self, *a): return False
    monkeypatch.setattr(alerts.urllib.request, "urlopen", lambda req, timeout=0: bodies.append(req.data.decode()) or Resp())
    client.application.config["ALERTS_SYNC"] = True
    scan = client.post("/api/demo", headers=H).get_json()
    assert len(bodies) == 1 and "Critical" in bodies[0] and alerts.last["results"][0]["ok"]
    set_env(monkeypatch, CYBERHAWK_TELEGRAM_TOKEN="1:abc", CYBERHAWK_TELEGRAM_CHAT="9", CYBERHAWK_ALERT_MIN="Bogus")
    assert alerts.settings()["min"] == "Critical"


# ---- cross-dataset (UNSW-NB15 format) ----
def fake_unsw(path, n=600):
    import numpy as np
    from cyberhawk import unsw
    rng = np.random.default_rng(1)
    rows = []
    cats = ["", "", "", "Reconnaissance", "DoS", "Exploits", " Fuzzers "]
    for i in range(n):
        cat = cats[i % len(cats)]
        r = dict.fromkeys(unsw.COLUMNS, "0")
        r.update(srcip=f"59.166.0.{i % 9}", dstip="149.171.126.1", sport="1000", dsport=["80", "0x000b", "-", "443"][i % 4],
                 proto="tcp" if i % 5 else "udp", state=["FIN", "RST", "INT", "CON"][i % 4], dur="0.5",
                 sbytes="300", dbytes="900", spkts="4", dpkts="5", stime=str(1421927414 + i), attack_cat=cat,
                 label="0" if cat == "" else "1")
        rows.append([r[c] for c in unsw.COLUMNS])
    import csv
    with open(path, "w", newline="") as f:
        csv.writer(f).writerows(rows)


def test_unsw_loader_maps_columns_and_labels(tmp_path):
    from cyberhawk import unsw
    fake_unsw(tmp_path / "UNSW-NB15_1.csv")
    df = unsw.load_folder(tmp_path)
    assert set(df["category"]) == {"normal", "reconnaissance", "dos", "exploits", "fuzzers"}
    assert set(df.loc[df.category == "normal", "label"]) == {"benign"}
    assert set(df.loc[df.category == "reconnaissance", "label"]) == {"port_scan"}
    assert set(df.loc[df.category == "dos", "label"]) == {"dos"}
    assert set(df.loc[df.category == "exploits", "label"]) == {"other_attack"}
    assert df["dst_port"].between(0, 65535).all()  # hex and "-" ports are coerced or dropped
    assert {"src_flows_5m", "timing_variation"} <= set(df.columns)
    try:
        unsw.load_folder(tmp_path / "missing")
    except ValueError as err:
        assert "UNSW-NB15" in str(err)
    else:
        raise AssertionError


def test_unsw_single_file_with_header_and_wrong_shape(tmp_path):
    import pandas as pd
    from cyberhawk import unsw
    fake_unsw(tmp_path / "raw.csv")
    raw = pd.read_csv(tmp_path / "raw.csv", header=None, names=unsw.COLUMNS, dtype=str)
    raw.columns = [c.capitalize() if c in ("label", "sload") else c for c in raw.columns]
    raw.to_csv(tmp_path / "UNSW-NB15.csv", index=False)  # one file, with a header row
    (tmp_path / "raw.csv").unlink()
    df = unsw.load_folder(tmp_path)
    assert {"normal", "dos"} <= set(df["category"])
    (tmp_path / "UNSW-NB15.csv").unlink()
    pd.DataFrame({"a": [1], "b": [2]}).to_csv(tmp_path / "UNSW-NB15_testing-set.csv", index=False)
    pd.DataFrame({"a": [1], "b": [2]}).to_csv(tmp_path / "UNSW_small.csv", index=False, header=False)
    try:
        unsw.load_folder(tmp_path)
    except ValueError as err:
        assert "49" in str(err)
    else:
        raise AssertionError


def test_cross_dataset_runs_end_to_end(tmp_path, monkeypatch):
    import cross_dataset
    from cyberhawk import model
    fake_unsw(tmp_path / "UNSW-NB15_1.csv")
    synth = model.train_synthetic(tmp_path / "m", rows=3000)
    monkeypatch.setattr(cross_dataset, "REAL_DIR", tmp_path / "m")
    r = cross_dataset.run(tmp_path, out=str(tmp_path / "out.json"))
    assert r["rows"] > 0 and 0 <= r["false_alarm_rate_on_normal"] <= 1
    assert "dos" in r["per_category"] and r["per_category"]["dos"]["correct_class"] == "dos"
    assert (tmp_path / "out.json").exists()


def test_unsw_within_dataset_runs(tmp_path):
    import unsw_within
    fake_unsw(tmp_path / "UNSW-NB15_1.csv", n=1400)
    r = unsw_within.run(tmp_path, out=str(tmp_path / "w.json"))
    assert r["train_rows"] > 0 and r["test_rows"] > 0
    assert 0 <= r["with_timing_features"]["false_alarm_rate_on_normal"] <= 1
    assert "dos" in r["without_timing_features"]["per_category"]


# ---- calibrate ----
def test_detector_calibrate_changes_normal_only(tmp_path):
    import numpy as np
    from cyberhawk import data, model
    df = data.generate(3000, seed=3)
    det = model.Detector().fit(df)
    normal = det.prepare(df[df.label == "benign"]).copy()
    shifted = normal.assign(fwd_bytes=normal["fwd_bytes"] * 40, bwd_bytes=normal["bwd_bytes"] * 40)
    before = (det.predict(shifted).label != "benign").mean()
    fresh = det.calibrate(shifted, 0.99)
    after = (fresh.predict(shifted).label != "benign").mean()
    assert after < before and fresh.calibrated_on == len(shifted)
    assert np.array_equal(fresh.clf.classes_, det.clf.classes_) and fresh.clf is not det.clf  # copy; classifier same
    assert not hasattr(det, "calibrated_on")  # the original is untouched
    for bad in (dict(normal_df=shifted.head(10)), dict(normal_df=shifted, quantile=1.5)):
        try:
            det.calibrate(**bad)
        except ValueError:
            pass
        else:
            raise AssertionError(bad)


def test_calibrate_command_saves_backs_up_and_refuses_worse(tmp_path):
    from cyberhawk import calibrate, data, model
    train = data.generate(3000, seed=4)
    model.Detector().fit(train).save(tmp_path)
    (tmp_path / "metrics.json").write_text("{}")
    normal = train[train.label == "benign"].copy()
    normal["fwd_bytes"] = normal["fwd_bytes"] * 30
    normal.to_csv(tmp_path / "mine.csv", index=False)
    dry = calibrate.calibrate(tmp_path / "mine.csv", tmp_path, dry_run=True)
    assert not dry["saved"] and not list(tmp_path.glob("*.bak-*"))
    done = calibrate.calibrate(tmp_path / "mine.csv", tmp_path)
    assert done["saved"] and done["alert_rate_after"] <= done["alert_rate_before"]
    assert list(tmp_path.glob(model.MODEL_FILE + ".bak-*"))
    assert model.Detector.load(tmp_path).calibrated_on == done["flows_used"]
    assert "calibrations" in (tmp_path / "metrics.json").read_text()
    small = normal.head(100)
    small.to_csv(tmp_path / "tiny.csv", index=False)
    try:
        calibrate.calibrate(tmp_path / "tiny.csv", tmp_path)
    except ValueError as err:
        assert "500" in str(err)
    else:
        raise AssertionError


def test_calibrate_experiment_runs(tmp_path):
    import calibrate_experiment
    from cyberhawk import data, model
    fake_unsw(tmp_path / "UNSW-NB15_1.csv", n=9000)
    det = model.Detector().fit(data.generate(3000, seed=5))
    r = calibrate_experiment.run(tmp_path, out=str(tmp_path / "o.json"), detector=det)
    assert {"original_model", "calibrated_99", "calibrated_95"} <= set(r)
    assert 0 <= r["anomaly_auc"]["calibrated"] <= 1 and set(r["alert_line_sweep"]) == {"0.9", "0.95", "0.97", "0.99", "0.999"}
    assert (tmp_path / "o.json").exists()


def test_calibrate_warns_when_the_normal_file_contains_attacks(tmp_path):
    from cyberhawk import calibrate, data, model
    train = data.generate(4000, seed=6)
    model.Detector().fit(train).save(tmp_path)
    (tmp_path / "metrics.json").write_text("{}")
    clean = train[train.label == "benign"].drop(columns="label")
    clean.to_csv(tmp_path / "clean.csv", index=False)
    assert calibrate.calibrate(tmp_path / "clean.csv", tmp_path, dry_run=True)["warning"] == ""
    mixed = train.drop(columns="label")  # attacks mixed in, no labels to filter them out
    mixed.to_csv(tmp_path / "mixed.csv", index=False)
    r = calibrate.calibrate(tmp_path / "mixed.csv", tmp_path, dry_run=True)
    assert r["suspect"]["share"] > 0.05 and "look like attacks" in r["warning"] and r["suspect"]["classes"]
    import pandas as pd
    review = pd.read_csv(tmp_path / "mixed_review.csv")
    assert r["review_file"].endswith("mixed_review.csv") and len(review) == min(r["suspect"]["flows"], 5000)
    assert {"csv_row", "predicted", "confidence", "src_ip"} <= set(review.columns)
    assert review["csv_row"].min() >= 2 and review["confidence"].is_monotonic_decreasing
    clean_report = calibrate.calibrate(tmp_path / "clean.csv", tmp_path, dry_run=True)
    assert clean_report["warning"] == "" and clean_report["suspect"]["share"] <= 0.05  # a few flows may still be listed


def test_compare_models_runs_and_reports_spread(tmp_path):
    import compare_models
    from cyberhawk import data, model
    df = model.Detector().prepare(data.generate(3000, seed=8))
    train, test = model.split_by_time(df)
    r = compare_models.run(train, test, out=str(tmp_path / "c.json"), seeds=(1, 2))
    for name in ("Random Forest", "Gradient boosting"):
        assert 0 <= r[name]["macro_f1"]["mean"] <= 1 and r[name]["macro_f1"]["sd"] >= 0 and r[name]["recall"]
    assert (tmp_path / "c.json").exists() and not list(tmp_path.glob("*.joblib"))
