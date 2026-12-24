"""Results on screen and in nmap's file formats, plus the JSON nmap never got."""

import json
import os
import tempfile
import time
import xml.etree.ElementTree as ET

from . import __version__, merge, xmlin
from .state import give_to_sudo_user

clean = xmlin.clean


def _name(host):
    names = host["hostnames"]
    return next((n["name"] for n in names if n["type"] == "user"), names[0]["name"] if names else "")


def _version(svc):
    parts = [svc.get("product", ""), svc.get("version", "")]
    if svc.get("extrainfo"):
        parts.append(f"({svc['extrainfo']})")
    return " ".join(filter(None, parts))


def _service_name(svc):
    name = svc.get("name", "")
    return f"{svc['tunnel']}/{name}" if svc.get("tunnel") else name


def _script_lines(script):
    lines = clean(f"{script['id']}: {script['output'].strip()}").splitlines()
    return [("|_" if i == len(lines) - 1 else "| ") + line for i, line in enumerate(lines)]


def text_report(state, open_only=False, reason=False):
    out = []
    for host, _ in merge.hosts(state, open_only):
        name = _name(host)
        out.append(f"Nmap scan report for {clean(name)} ({host['address']})" if name
                   else f"Nmap scan report for {host['address']}")
        for group in host["not_shown"]:
            if not open_only:
                out.append(f"Not shown: {group['count']:,} {group['state']} ports")
        rows = [["PORT", "STATE", "SERVICE"] + (["REASON"] if reason else []) + ["VERSION"]]
        for port in host["ports"].values():
            svc = port.get("service", {})
            rows.append([f"{port['port']}/{port['protocol']}", port["state"], _service_name(svc) or "unknown"]
                        + ([port["reason"]] if reason else []) + [_version(svc)])
        if not any(row[-1] for row in rows[1:]):
            rows = [row[:-1] for row in rows]
        if len(rows) > 1:
            widths = [max(len(r[i]) for r in rows) for i in range(len(rows[0]))]
            for row, port in zip(rows, [None, *host["ports"].values()]):
                out.append(clean(" ".join(c.ljust(w) for c, w in zip(row, widths))).rstrip())
                for script in (port or {}).get("scripts", []):
                    out += _script_lines(script)
        if host.get("mac"):
            out.append(f"MAC Address: {host['mac']}" + (f" ({clean(host['vendor'])})" if host.get("vendor") else ""))
        if host.get("os"):
            best = host["os"][0]
            out.append(f"OS guess: {clean(best['name'])} ({best['accuracy']}%)")
        if host.get("host_scripts"):
            out.append("Host script results:")
            for script in host["host_scripts"]:
                out += _script_lines(script)
        if host.get("trace"):
            out.append("Traceroute: " + " > ".join(h["address"] or "*" for h in host["trace"]))
        if host.get("timed_out"):
            out.append("Warning: this host timed out or went away during the scan, so its results are incomplete.")
        out.append("")
    return "\n".join(out)


def as_json(state, command, open_only=False):
    done, total = state.counts()
    hosts = []
    for host, _ in merge.hosts(state, open_only):
        ports = []
        for port in host["ports"].values():
            port = dict(port)
            if "service" in port:
                port["service"] = {k: v for k, v in port["service"].items() if k != "method"}
            ports.append(port)
        hosts.append({**host, "ports": ports})
    return {
        "tool": "resumap", "version": __version__, "nmap_version": state.header.get("nmap", ""),
        "command": command, "started": _iso(state.header["created"]),
        "finished": _iso(state.finished) if state.finished else None,
        "complete": bool(state.finished), "ports_done": done, "ports_total": total,
        "connection_checked": not state.unverified, "hosts": hosts,
    }


def _iso(stamp):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(stamp))


def as_xml(state, command, open_only=False):
    start, end = state.header["created"], state.finished or time.time()
    root = ET.Element("nmaprun", scanner="nmap", args=command, start=str(int(start)),
                      startstr=time.ctime(start), version=state.header.get("nmap", ""), xmloutputversion="1.05")
    for proto, text in state.header["ports"].items():
        ET.SubElement(root, "scaninfo", type=state.header["types"].get(proto, "connect"), protocol=proto,
                      numservices=str(len(state.wanted()[proto])), services=text)
    ET.SubElement(root, "verbose", level="0")
    ET.SubElement(root, "debugging", level="0")
    found = merge.hosts(state, open_only)
    for host, node in found:
        root.append(_xml_host(host, node))
    down = sum(s.get("down", 0) for s in state.steps)
    stats = ET.SubElement(root, "runstats")
    done, total = state.counts()
    status = {"exit": "success"} if state.finished else {
        "exit": "error", "errormsg": f"stopped early: {done} of {total} ports done"}
    ET.SubElement(stats, "finished", time=str(int(end)), timestr=time.ctime(end),
                  summary=f"{len(found) + down} IP addresses ({len(found)} hosts up) scanned",
                  elapsed=f"{end - start:.2f}", **status)
    ET.SubElement(stats, "hosts", up=str(len(found)), down=str(down), total=str(len(found) + down))
    return ('<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE nmaprun>\n'
            + ET.tostring(root, encoding="unicode") + "\n")


def _xml_host(host, node):
    if node is None:
        node = ET.Element("host")
        ET.SubElement(node, "status", state="up", reason=host["reason"] or "user-set", reason_ttl="0")
        ET.SubElement(node, "address", addr=host["address"],
                      addrtype="ipv6" if ":" in host["address"] else "ipv4")
        if host.get("mac"):
            mac = ET.SubElement(node, "address", addr=host["mac"], addrtype="mac")
            if host.get("vendor"):
                mac.set("vendor", host["vendor"])
        names = ET.SubElement(node, "hostnames")
        for name in host["hostnames"]:
            ET.SubElement(names, "hostname", **name)
    old = {(p.get("protocol"), int(p.get("portid"))): p for p in node.findall("ports/port")}
    ports = ET.Element("ports")
    for group in host["not_shown"]:
        ET.SubElement(ports, "extraports", state=group["state"], count=str(group["count"]))
    for port in host["ports"].values():
        known = old.get((port["protocol"], port["port"]))
        if known is not None:
            ports.append(known)
            continue
        item = ET.SubElement(ports, "port", protocol=port["protocol"], portid=str(port["port"]))
        ET.SubElement(item, "state", state=port["state"], reason=port["reason"], reason_ttl="0")
        if port.get("service", {}).get("name"):
            ET.SubElement(item, "service", name=port["service"]["name"], method="table", conf="3")
    where = node.find("ports")
    if where is not None:
        index = list(node).index(where)
        node.remove(where)
    else:
        index = 1 + max(i for i, c in enumerate(node) if c.tag in ("status", "address", "hostnames"))
    node.insert(index, ports)
    return node


def as_grepable(state, command, open_only=False):
    out = [f"# Nmap {state.header.get('nmap', '')} scan initiated {time.ctime(state.header['created'])} as: {command}"]
    for host, _ in merge.hosts(state, open_only):
        head = f"Host: {host['address']} ({clean(_name(host))})"
        out.append(f"{head}\tStatus: Up")
        cells = []
        for port in host["ports"].values():
            svc = port.get("service", {})
            fields = [str(port["port"]), port["state"], port["protocol"], "",
                      _service_name(svc).replace("/", "|"), "", _version(svc).replace("/", "|"), ""]
            cells.append("/".join(clean(f) for f in fields))
        line = head + ("\tPorts: " + ", ".join(cells) if cells else "")
        if host["not_shown"]:
            biggest = max(host["not_shown"], key=lambda g: g["count"])
            line += f"\tIgnored State: {biggest['state']} ({biggest['count']})"
        out.append(line)
    out.append("# Nmap done" if state.finished else "# Stopped early")
    return "\n".join(out) + "\n"


def write_all(state, parsed, command):
    """Write every file the user asked for. Returns the paths."""
    written = []
    for kind, path in parsed.outputs.items():
        if kind == "xml":
            text = as_xml(state, command, parsed.open_only)
        elif kind == "json":
            text = json.dumps(as_json(state, command, parsed.open_only), indent=2) + "\n"
        elif kind == "grepable":
            text = as_grepable(state, command, parsed.open_only)
        else:
            text = f"# {command}\n" + text_report(state, parsed.open_only, parsed.own.get("reason", False))
        if path == "-":
            print(text, end="", flush=True)
        else:
            _write(path, text)
            written.append(path)
    return written


def _write(path, text):
    """Replace the file in one move, so nobody ever reads half of it."""
    folder = os.path.dirname(os.path.abspath(path))
    fd, tmp = tempfile.mkstemp(prefix=".resumap-", dir=folder)
    try:
        give_to_sudo_user(fd)
        umask = os.umask(0)
        os.umask(umask)
        os.fchmod(fd, 0o666 & ~umask)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise
