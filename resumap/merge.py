"""Put the steps back together as if nmap had done it in one go."""

import xml.etree.ElementTree as ET

from . import xmlin


def hosts(state, open_only=False):
    """[(host dict, detail XML element or None)] in the order nmap first reported them."""
    merged = {}
    for step in state.steps:
        for host in step["hosts"]:
            mine = merged.setdefault(host["address"], {**host, "ports": {}, "not_shown": []})
            mine["ports"].update(host["ports"])
            mine["not_shown"] = mine["not_shown"] + host["not_shown"]
            if host.get("timed_out"):
                mine["timed_out"] = True
    out = []
    for address, host in merged.items():
        node = None
        if address in state.details:
            node = ET.fromstring(state.details[address])
            detail = xmlin.read_host(node)
            _take_out(host, detail)
            host["ports"].update(detail["ports"])
            for key in ("os", "host_scripts", "trace", "mac", "vendor"):
                if key in detail:
                    host[key] = detail[key]
        host["not_shown"] = _group(host["not_shown"])
        if open_only:
            host["ports"] = {k: v for k, v in host["ports"].items() if v["state"].startswith("open")}
        host["ports"] = dict(sorted(host["ports"].items(),
                                    key=lambda kv: (kv[1]["protocol"] != "tcp", kv[1]["protocol"], kv[1]["port"])))
        out.append((host, node))
    return out


def _take_out(host, detail):
    """A port the detail run listed on its own must not also be counted under "not shown"."""
    for key, entry in detail["ports"].items():
        if key in host["ports"]:
            continue
        for i, group in enumerate(host["not_shown"]):
            listed = xmlin.P.parse(group["ports"].get(entry["protocol"], ""))
            if entry["port"] in listed:
                ports = {**group["ports"], entry["protocol"]: xmlin.P.fmt(listed - {entry["port"]})}
                host["not_shown"][i] = {**group, "count": group["count"] - 1, "ports": ports}
                break


def _group(groups):
    by_state = {}
    for group in groups:
        mine = by_state.setdefault(group["state"], {"state": group["state"], "count": 0, "ports": {}})
        mine["count"] += group["count"]
        for proto, text in group["ports"].items():
            mine["ports"][proto] = xmlin.P.fmt(xmlin.P.parse(mine["ports"].get(proto, "")) | xmlin.P.parse(text))
    return [g for g in by_state.values() if g["count"]]
