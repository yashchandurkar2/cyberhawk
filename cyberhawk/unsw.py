"""Load UNSW-NB15 (the four raw CSV files, no header row) in CYBERHAWK's flow format.

UNSW-NB15 has no TCP flag counts, so SYN, ACK and RST are estimated from the connection state.
That is a rough stand-in, so cross-dataset scores here are a lower bound, not a fair match.
"""
from pathlib import Path

import numpy as np
import pandas as pd

from . import data
from .windows import add_windows

COLUMNS = ["srcip", "sport", "dstip", "dsport", "proto", "state", "dur", "sbytes", "dbytes", "sttl", "dttl",
           "sloss", "dloss", "service", "sload", "dload", "spkts", "dpkts", "swin", "dwin", "stcpb", "dtcpb",
           "smeansz", "dmeansz", "trans_depth", "res_bdy_len", "sjit", "djit", "stime", "ltime", "sintpkt",
           "dintpkt", "tcprtt", "synack", "ackdat", "is_sm_ips_ports", "ct_state_ttl", "ct_flw_http_mthd",
           "is_ftp_login", "ct_ftp_cmd", "ct_srv_src", "ct_srv_dst", "ct_dst_ltm", "ct_src_ltm",
           "ct_src_dport_ltm", "ct_dst_sport_ltm", "ct_dst_src_ltm", "attack_cat", "label"]
assert len(COLUMNS) == 49
USE = ["srcip", "dstip", "dsport", "proto", "state", "dur", "sbytes", "dbytes", "spkts", "dpkts", "stime",
       "attack_cat", "label"]

# UNSW attack types that CYBERHAWK has a class for. The rest are "other attacks".
SAME = {"reconnaissance": "port_scan", "dos": "dos"}
OTHER = {"exploits", "fuzzers", "generic", "backdoor", "backdoors", "shellcode", "analysis", "worms"}


def category(value):
    name = str(value).strip().lower()
    if name in ("", "nan", "normal"):
        return "normal"
    return "backdoor" if name == "backdoors" else name


def convert(raw):
    """Rows as read from a UNSW-NB15 file -> CYBERHAWK columns plus `category` (the UNSW label)."""
    d = pd.DataFrame({
        "timestamp": pd.to_datetime(pd.to_numeric(raw["stime"], errors="coerce"), unit="s", errors="coerce"),
        "src_ip": raw["srcip"], "dst_ip": raw["dstip"],
        "duration_s": raw["dur"], "fwd_packets": raw["spkts"], "bwd_packets": raw["dpkts"],
        "fwd_bytes": raw["sbytes"], "bwd_bytes": raw["dbytes"],
        # dsport is sometimes hex text or "-"
        "dst_port": pd.to_numeric(raw["dsport"], errors="coerce"),
    })
    tcp = raw["proto"].astype(str).str.lower().eq("tcp")
    state = raw["state"].astype(str).str.upper()
    spk, dpk = pd.to_numeric(raw["spkts"], errors="coerce"), pd.to_numeric(raw["dpkts"], errors="coerce")
    answered = tcp & state.isin(["FIN", "CON", "ACC", "CLO"]) & (dpk > 0)
    d["syn_count"] = np.where(tcp, 1, 0)
    d["ack_count"] = np.where(answered, spk + dpk - 1, 0)
    d["rst_count"] = np.where(tcp & state.eq("RST"), 1, 0)
    d["category"] = raw["attack_cat"].map(category)
    d = d.dropna(subset=["dst_port", "duration_s", "fwd_packets", "bwd_packets", "fwd_bytes", "bwd_bytes"])
    d["dst_port"] = d["dst_port"].clip(lower=0, upper=65535)
    d.loc[d["category"].eq("normal"), "label"] = "benign"
    d["label"] = d["label"].fillna(d["category"].map(SAME)).fillna("other_attack")
    return d


def _read(path):
    """Read one UNSW-NB15 file, with or without a header row."""
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        first = f.readline().lower()
    if "srcip" in first and "attack_cat" in first:
        raw = pd.read_csv(path, encoding_errors="replace", low_memory=False, dtype=str)
        raw.columns = [str(c).strip().lower() for c in raw.columns]
        missing = [c for c in USE if c not in raw.columns]
        if missing:
            raise ValueError(f"{Path(path).name} is missing columns: {', '.join(missing)}")
        return raw
    raw = pd.read_csv(path, header=None, encoding_errors="replace", low_memory=False, dtype=str)
    if raw.shape[1] != len(COLUMNS):
        raise ValueError(f"{Path(path).name} has {raw.shape[1]} columns, not the 49 of the raw UNSW-NB15 files. "
                         "The training-set and testing-set files have no IP addresses or times, so they cannot be used.")
    raw.columns = COLUMNS
    return raw


def load_file(path, cap=30000):
    d = convert(_read(path))
    d = data.normalise(d)
    d = add_windows(d)  # on every flow in the file, before sampling
    keep = d.groupby("category", group_keys=False)["category"].apply(lambda g: g.sample(min(len(g), cap), random_state=42))
    return d.loc[keep.index.sort_values()]


SKIP = ("feature", "_gt", "list_events", "training", "testing")


def load_folder(folder, cap=30000):
    files = sorted(p for p in Path(folder).rglob("*.csv")
                   if p.name.lower().startswith("unsw") and not any(s in p.name.lower() for s in SKIP))
    if not files:
        raise ValueError(f"No UNSW-NB15 CSV files (UNSW-NB15.csv or UNSW-NB15_1.csv ...) found in {folder}")
    parts = []
    for p in files:
        print(f"Reading {p.name} ...", flush=True)
        parts.append(load_file(p, cap))
    return pd.concat(parts, ignore_index=True)
