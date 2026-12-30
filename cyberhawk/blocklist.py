"""Turn a scan's incidents into a reviewable list of source addresses to block or isolate."""
import ipaddress

from .intel import SEVERITY_ORDER

FORMATS = ("txt", "netsh", "iptables")


def _usable(text):
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return None
    if ip.is_loopback or ip.is_unspecified or ip.is_multicast or ip.is_link_local:
        return None  # never suggest blocking the machine itself or special addresses
    return ip


def build(scan, minimum="High", fmt="txt"):
    if minimum not in SEVERITY_ORDER:
        raise ValueError("Minimum severity must be Critical, High, Medium or Low")
    if fmt not in FORMATS:
        raise ValueError("Format must be txt, netsh or iptables")
    limit = SEVERITY_ORDER[minimum]
    worst = {}  # address -> (severity rank, incident ids, threat names)
    for inc in scan["incidents"]:
        ip = _usable(inc["source"])
        if ip is None or SEVERITY_ORDER[inc["severity"]] > limit or inc.get("status") == "False alarm":
            continue
        rank, ids, names = worst.get(str(ip), (9, [], set()))
        worst[str(ip)] = (min(rank, SEVERITY_ORDER[inc["severity"]]), ids + [inc["id"]], names | {inc["name"]})
    head = [f"# CYBERHAWK scan #{scan['id']}: sources of incidents rated {minimum} or higher",
            "# These are model predictions. Review every line before use.",
            "# Addresses marked (internal) are machines on a private network: blocking them isolates a",
            "# possibly infected machine, it does not stop an outside attacker.",
            "# Incidents marked 'False alarm' in the dashboard are left out."]
    lines = []
    for address, (_, ids, names) in sorted(worst.items(), key=lambda kv: (kv[1][0], kv[0])):
        ip = ipaddress.ip_address(address)
        note = f"# {', '.join(sorted(names))}; incident(s) {', '.join('#' + str(i) for i in sorted(ids))}"
        note += " (internal)" if ip.is_private else ""
        lines.append(note)
        if fmt == "txt":
            lines.append(address)
        elif fmt == "netsh":
            lines.append(f'netsh advfirewall firewall add rule name="CYBERHAWK block {address}" dir=in action=block remoteip={address}')
        else:
            tool = "ip6tables" if ip.version == 6 else "iptables"
            lines.append(f"{tool} -A INPUT -s {address} -j DROP")
    if not lines:
        lines = ["# No addresses matched."]
    return "\n".join(head + [""] + lines) + "\n"
