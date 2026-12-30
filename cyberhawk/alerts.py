"""Optional alerts for new high-severity incidents (Telegram and/or email).

Off unless you set environment variables. Turning it on sends a short text (severity, threat name, source address
and flow count, no file name and no raw evidence) to the service you configured, so the app is then no longer
fully offline. Secrets are only read from the environment and are removed from any error text.
"""
import os
import smtplib
import ssl
import threading
import time
import urllib.error
import urllib.request
from email.message import EmailMessage

from .intel import SEVERITY_ORDER

last = {"when": None, "results": []}  # outcome of the latest send, shown on the Model page (never holds secrets)
MAX_LINES = 8


def settings(env=None):
    e = os.environ if env is None else env
    minimum = e.get("CYBERHAWK_ALERT_MIN", "Critical")
    return {
        "min": minimum if minimum in SEVERITY_ORDER else "Critical",
        "tg_token": e.get("CYBERHAWK_TELEGRAM_TOKEN", "").strip(), "tg_chat": e.get("CYBERHAWK_TELEGRAM_CHAT", "").strip(),
        "smtp_host": e.get("CYBERHAWK_SMTP_HOST", "").strip(), "smtp_port": int(e.get("CYBERHAWK_SMTP_PORT", "587") or 587),
        "smtp_user": e.get("CYBERHAWK_SMTP_USER", "").strip(), "smtp_password": e.get("CYBERHAWK_SMTP_PASSWORD", ""),
        "mail_to": e.get("CYBERHAWK_ALERT_TO", "").strip(),
    }


def channels(cfg=None):
    cfg = cfg or settings()
    found = []
    if cfg["tg_token"] and cfg["tg_chat"]:
        found.append("Telegram")
    if cfg["smtp_host"] and cfg["smtp_user"] and cfg["smtp_password"] and cfg["mail_to"]:
        found.append("Email")
    return found


def compose(scan, minimum="Critical"):
    """(subject, text) for the new incidents at or above `minimum`, or None when there are none."""
    limit = SEVERITY_ORDER[minimum]
    hits = [i for i in scan["incidents"] if SEVERITY_ORDER[i["severity"]] <= limit and i.get("status", "New") == "New"]
    if not hits:
        return None
    counts = {}
    for i in hits:
        counts[i["severity"]] = counts.get(i["severity"], 0) + 1
    mix = ", ".join(f"{n} {sev}" for sev, n in sorted(counts.items(), key=lambda kv: SEVERITY_ORDER[kv[0]]))
    subject = f"CYBERHAWK scan #{scan['id']}: {mix} incident(s)"
    lines = [f"[{i['severity']}] {i['name']} from {i['source']} ({i['flows']} flows)" for i in hits[:MAX_LINES]]
    if len(hits) > MAX_LINES:
        lines.append(f"... and {len(hits) - MAX_LINES} more")
    text = subject + "\n\n" + "\n".join(lines) + "\n\nThese are model predictions. Check them in the dashboard before acting."
    return subject, text[:3500]


def _scrub(err, cfg):
    text = f"{type(err).__name__}: {err}"
    for secret in (cfg["tg_token"], cfg["smtp_password"], cfg["smtp_user"]):
        if secret:
            text = text.replace(secret, "***")
    return text[:200]


def _telegram(cfg, text):
    import json
    req = urllib.request.Request(f"https://api.telegram.org/bot{cfg['tg_token']}/sendMessage",
                                 json.dumps({"chat_id": cfg["tg_chat"], "text": text}).encode(),
                                 {"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=15) as resp:
        if resp.status != 200:
            raise OSError(f"Telegram answered {resp.status}")


def _email(cfg, subject, text):
    msg = EmailMessage()
    msg["Subject"], msg["From"], msg["To"] = subject, cfg["smtp_user"], cfg["mail_to"]
    msg.set_content(text)
    with smtplib.SMTP(cfg["smtp_host"], cfg["smtp_port"], timeout=20) as smtp:
        smtp.starttls(context=ssl.create_default_context())
        smtp.login(cfg["smtp_user"], cfg["smtp_password"])
        smtp.send_message(msg)


def deliver(subject, text, cfg=None):
    cfg = cfg or settings()
    results = []
    for name in channels(cfg):
        try:
            (_telegram(cfg, text) if name == "Telegram" else _email(cfg, subject, text))
            results.append({"channel": name, "ok": True, "error": ""})
        except Exception as err:  # a failing alert must never break a scan
            results.append({"channel": name, "ok": False, "error": _scrub(err, cfg)})
    last.update(when=time.strftime("%Y-%m-%d %H:%M:%S"), results=results)
    return results


def notify(scan):
    cfg = settings()
    if not channels(cfg):
        return []
    message = compose(scan, cfg["min"])
    return deliver(*message, cfg) if message else []


def notify_async(scan):
    if channels():
        threading.Thread(target=notify, args=(scan,), daemon=True).start()


def status():
    cfg = settings()
    return {"channels": channels(cfg), "min": cfg["min"], "last": last}


def send_test():
    cfg = settings()
    if not channels(cfg):
        raise ValueError("No alert channel is set up. See the README section on alerts.")
    return deliver("CYBERHAWK test alert", "CYBERHAWK test alert: your alert settings work.", cfg)
