"""Read nmap's XML into plain dicts."""

import re
import xml.etree.ElementTree as ET

from . import ports as P

ANSWERED = ("open", "closed", "unfiltered")  # states that prove the target replied


def _script(node):
    out = {"id": node.get("id", ""), "output": node.get("output", "")}
    data = _structured(node)
    if data:
        out["data"] = data
    return out


def _structured(node):
    """NSE's structured output (<table>/<elem>) as dicts and lists."""
    keyed, plain = {}, []
    for child in node:
        if child.tag == "elem":
            val = child.text or ""
        elif child.tag == "table":
            val = _structured(child)
        else:
            continue
        key = child.get("key")
        if key is None:
            plain.append(val)
        else:
            keyed[key] = val
    if keyed and plain:
        keyed["items"] = plain
    return keyed or plain


def _service(node):
    if node is None:
        return None
    svc = {k: node.get(k) for k in ("name", "product", "version", "extrainfo", "tunnel", "ostype",
                                    "hostname", "devicetype", "method") if node.get(k)}
    cpes = [c.text for c in node.findall("cpe") if c.text]
    if cpes:
        svc["cpe"] = cpes
    return svc


def read_host(node):
    host = {"address": "", "status": "up", "reason": "", "hostnames": [], "ports": {}, "not_shown": []}
    status = node.find("status")
    if status is not None:
        host["status"], host["reason"] = status.get("state", ""), status.get("reason", "")
    for addr in node.findall("address"):
        if addr.get("addrtype") == "mac":
            host["mac"] = addr.get("addr")
            if addr.get("vendor"):
                host["vendor"] = addr.get("vendor")
        elif not host["address"]:
            host["address"] = addr.get("addr", "")
    for name in node.findall("hostnames/hostname"):
        host["hostnames"].append({"name": name.get("name", ""), "type": name.get("type", "")})
    for group in node.findall("ports/extraports"):
        listed = {}
        for why in group.findall("extrareasons"):
            if why.get("ports"):
                proto = why.get("proto", "tcp")
                listed[proto] = P.fmt(P.parse(listed.get(proto, "")) | P.parse(why.get("ports")))
        host["not_shown"].append({"state": group.get("state", ""), "count": int(group.get("count", 0)),
                                  "ports": listed})
    for port in node.findall("ports/port"):
        state = port.find("state")
        entry = {"port": int(port.get("portid")), "protocol": port.get("protocol"),
                 "state": state.get("state"), "reason": state.get("reason", "")}
        svc = _service(port.find("service"))
        if svc:
            entry["service"] = svc
        scripts = [_script(s) for s in port.findall("script")]
        if scripts:
            entry["scripts"] = scripts
        host["ports"][f"{entry['protocol']}/{entry['port']}"] = entry
    host_scripts = [_script(s) for s in node.findall("hostscript/script")]
    if host_scripts:
        host["host_scripts"] = host_scripts
    os = [{"name": m.get("name"), "accuracy": int(m.get("accuracy", 0))} for m in node.findall("os/osmatch")]
    if os:
        host["os"] = os[:5]
    hops = [{"ttl": int(h.get("ttl", 0)), "address": h.get("ipaddr"), "rtt": h.get("rtt")}
            for h in node.findall("trace/hop")]
    if hops:
        host["trace"] = hops
    if node.get("timedout") == "true":
        host["timed_out"] = True
    return host


def read_file(path):
    """(root element, [host elements that are up], {protocol: scan type}, {protocol: ports})."""
    root = ET.parse(path).getroot()
    info = root.findall("scaninfo")
    return (root,
            [h for h in root.findall("host") if h.find("status") is None or h.find("status").get("state") == "up"],
            {i.get("protocol"): i.get("type") for i in info},
            {i.get("protocol"): i.get("services", "") for i in info})


def ports_in(host, states, proto=None):
    """Every port of a host in one of these states, including the ones nmap only summarised."""
    found = set()
    for entry in host["ports"].values():
        if entry["state"] in states and proto in (None, entry["protocol"]):
            found.add((entry["protocol"], entry["port"]))
    for group in host["not_shown"]:
        if group["state"] in states:
            for name, text in group["ports"].items():
                if proto in (None, name):
                    found.update((name, p) for p in P.parse(text))
    return found


CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")


def clean(text):
    """Banners come from the target; keep its control characters out of the terminal."""
    return CONTROL.sub("?", str(text))
