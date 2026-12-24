"""Run nmap in steps, save each one, and refuse to save steps the network ruined."""

import collections
import ctypes
import ipaddress
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET

from . import merge
from . import ports as P
from . import xmlin

STEP_SECONDS = 30      # aim for steps about this long, so that is the most a stop can cost
FIRST_STEP = {"tcp": 1000, "udp": 100, "sctp": 100}
MIN_STEP = 100
LOOK_EVERY = 5         # seconds between "are you still there?" checks while a step runs
FOUND = re.compile(r"^Discovered open port (\d+)/(\w+) on (\S+)")
STATS = re.compile(r"About ([\d.]+)% done")
NET_ERROR = re.compile(r"network is unreachable|network is down|no route to host", re.I)


class NmapError(Exception):
    pass


class Lost(Exception):
    """The target stopped answering and did not come back in time."""


class HostDown(Exception):
    pass


class Dropped(Exception):
    """Noticed while a step was still running."""


def _die_with_parent():
    """If resumap is killed outright, don't leave nmap scanning in the background."""
    if sys.platform == "linux":
        ctypes.CDLL(None).prctl(1, signal.SIGTERM)


def _end(proc):
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
    proc.stdout.close()


def find_nmap():
    path = shutil.which("nmap")
    if not path:
        raise NmapError("nmap is not installed, or not on your PATH: https://nmap.org/download")
    return path


class Runner:
    def __init__(self, parsed, ui):
        self.nmap, self.args, self.ui = find_nmap(), parsed, ui
        self.tmp = tempfile.TemporaryDirectory(prefix="resumap-")
        self.rechecked = set()
        self.runs = 0

    # -- one nmap run ----------------------------------------------------
    def run(self, args, on_line=None):
        """Run nmap, return (parsed XML, stderr text). on_line may itself run a quick nmap."""
        self.runs += 1
        out = os.path.join(self.tmp.name, f"{self.runs}.xml")
        with tempfile.TemporaryFile("w+", dir=self.tmp.name, errors="replace") as err:
            # Its own session, so Ctrl+C reaches resumap first and it can save before stopping nmap.
            proc = subprocess.Popen([self.nmap, *args, "-oX", out], stdin=subprocess.DEVNULL,
                                    stdout=subprocess.PIPE, stderr=err, text=True, errors="replace",
                                    start_new_session=True, preexec_fn=_die_with_parent)
            tail = collections.deque(maxlen=5)
            try:
                for line in proc.stdout:
                    tail.append(line.strip())
                    if on_line:
                        on_line(line)
                code = proc.wait()
            finally:
                _end(proc)
            err.seek(0)
            errors = err.read()
        if code != 0:
            raise NmapError(errors.strip() or "\n".join(filter(None, tail)) or f"nmap exited with code {code}")
        try:
            return xmlin.read_file(out), errors
        except (ET.ParseError, OSError) as why:
            raise NmapError(f"nmap's XML output could not be read: {why}")
        finally:
            if os.path.exists(out):
                os.unlink(out)

    def close(self):
        self.tmp.cleanup()

    # -- asking nmap what the command means --------------------------------
    def _all_scan_flags(self):
        return [f for proto in ("tcp", "udp", "sctp") for f in self.args.scan_flags(proto)]

    def expand(self, port_args):
        """Let nmap itself work out which ports it would scan. No packets are sent."""
        (_, _, types, services), _ = self.run(self.args.base + self._all_scan_flags() + port_args)
        return {proto: P.parse(text) for proto, text in services.items() if text}, types

    def plan(self):
        """Header fields for a new scan."""
        wanted, types = self.expand(self.args.ports)
        if not any(wanted.values()):
            raise NmapError("that command selects no ports to scan")
        if "ipproto" in types:
            raise NmapError("IP protocol scans can't be resumed; run nmap itself")
        common = {}
        if not self.args.sequential and sum(map(len, wanted.values())) > 1000:
            common, _ = self.expand(["--top-ports", "1000"])
        return {"ports": {k: P.fmt(v) for k, v in wanted.items()}, "types": types,
                "common": {k: P.fmt(v & wanted.get(k, set())) for k, v in common.items()}}

    # -- choosing the next step ------------------------------------------
    def next_step(self, state):
        remaining = state.remaining()
        common = {k: P.parse(v) for k, v in state.header.get("common", {}).items()}
        for pool in ({k: v & common.get(k, set()) for k, v in remaining.items()}, remaining):
            for proto in ("tcp", "udp", "sctp"):
                if pool.get(proto):
                    return proto, set(sorted(pool[proto])[:self._size(state, proto)])
        return None

    def _size(self, state, proto):
        if self.args.own.get("step"):
            return self.args.own["step"]
        last = next((s for s in reversed(state.steps) if s["proto"] == proto), None)
        if not last:
            return FIRST_STEP[proto]
        count = len(P.parse(last["ports"]))
        ideal = STEP_SECONDS * count / max(last["secs"], 0.5)
        return int(max(MIN_STEP, min(ideal, max(1000, count * 8))))

    # -- the scan ----------------------------------------------------------
    def scan(self, state):
        if state.steps and (self.next_step(state) or self.missing_details(state)):
            self.ui.checking()
            if self.answering(known_hosts(state)) is False:
                self.wait_until_back(known_hosts(state))
        while True:
            step = self.next_step(state)
            if not step:
                break
            self.one_step(state, *step)
        for host in self.missing_details(state):
            self.one_detail(state, host)
        state.add("finished", at=time.time())

    def one_step(self, state, proto, ports):
        first = not state.steps
        base = self.args.base + self.args.scan_flags(proto)
        spec = {"tcp": "T:", "udp": "U:", "sctp": "S:"}[proto] + P.fmt(ports)
        if first:
            where = self.args.discovery + self.args.targets
        else:
            where = ["-Pn", "-n"] + self._targets(known_hosts(state))
        retried = False
        while True:
            started = looked = time.time()
            done, total = state.counts()

            def follow(line):
                nonlocal looked
                hit = FOUND.match(line)
                if hit:
                    port, name, addr = int(hit[1]), hit[2], hit[3]
                    if (addr, name, port) not in state.seen:
                        state.add("seen", addr=addr, proto=name, port=port)
                        self.ui.found(addr, name, port)
                hit = STATS.search(line)
                if hit:
                    self.ui.progress(done + len(ports) * float(hit[1]) / 100, total)
                # After a drop nmap can crawl on for many minutes, so don't wait for it to end.
                if time.time() - looked > LOOK_EVERY:
                    there = self._spotted(state)
                    if there and self.answering(there) is False and self.answering(there) is False:
                        raise Dropped
                    looked = time.time()

            self.ui.progress(done, total)
            try:
                (root, nodes, _, _), errors = self.run(
                    base + ["-v", "--stats-every", "2s", "-p", spec] + where, follow)
            except Dropped:
                self.wait_until_back(self._spotted(state))
                continue
            except NmapError:
                # With no route left nmap gives up altogether. That is a lost connection too.
                if first or self.answering(known_hosts(state)) is not False:
                    raise
                self.wait_until_back(known_hosts(state))
                continue
            secs = time.time() - started
            hosts = [xmlin.read_host(n) for n in nodes]
            if first and not hosts:
                raise HostDown
            known = hosts if first else known_hosts(state)
            alive = self.answering(known, hosts) if hosts else False
            if alive is False:
                self.wait_until_back(known, hosts)
                continue
            if NET_ERROR.search(errors) and not retried:
                self.ui.note("The network dropped during that step, so it is being scanned again.")
                retried = True
                continue
            break
        present = {h["address"] for h in hosts}
        for host in known:
            if host["address"] not in present:
                self.ui.note(f"{host['address']} stopped answering partway through.")
                hosts.append({"address": host["address"], "status": "up", "reason": "", "hostnames": [],
                              "ports": {}, "not_shown": [], "timed_out": True})
        again = self._doubtful(state, proto, hosts)
        if again:
            self.rechecked |= {(proto, p) for p in again}
            ports = ports - again
            for host in hosts:
                _forget(host, proto, again)
        stats = root.find("runstats/hosts")
        state.add("step", proto=proto, ports=P.fmt(ports), secs=round(secs, 2), hosts=hosts,
                  checked=alive is not None,
                  down=int(stats.get("down", 0)) if first and stats is not None else 0)
        done, total = state.counts()
        self.ui.step(done, total)

    def _doubtful(self, state, proto, hosts):
        """Filtered ports on a host that otherwise answers: scan them twice before believing it.

        A drop that starts and ends within one step looks exactly like this. On a
        host where most ports are filtered, a second look would double the scan.
        """
        doubtful = set()
        before = {h["address"]: h for h in known_hosts(state)}
        for host in hosts if proto == "tcp" and not self.args.own.get("no-check") else ():
            silent = {p for _, p in xmlin.ports_in(host, ("filtered",), proto)}
            seen = [h for h in (host, before.get(host["address"])) if h]
            answered = sum(len(xmlin.ports_in(h, xmlin.ANSWERED, proto)) for h in seen)
            if len(silent) <= answered:
                doubtful |= {p for p in silent if (proto, p) not in self.rechecked}
        return doubtful

    def _targets(self, hosts):
        words = [w for w in self.args.targets if "%" in w]
        if len(hosts) == 1 and words:       # link-local IPv6 needs its interface
            return words
        names = [str(ipaddress.ip_address(h["address"])) for h in hosts]
        if len(names) <= 20:
            return names
        path = os.path.join(self.tmp.name, "targets")
        with open(path, "w") as handle:
            handle.write("\n".join(names))
        return ["-iL", path]

    def _spotted(self, state):
        """Known hosts, or during the very first step, the open ports seen so far."""
        if state.steps:
            return known_hosts(state)
        hosts = {}
        for addr, proto, port in state.seen:
            host = hosts.setdefault(addr, {"address": addr, "reason": "", "ports": {}, "not_shown": []})
            host["ports"][f"{proto}/{port}"] = {"protocol": proto, "port": port, "state": "open"}
        return list(hosts.values())

    # -- is the target still there? ------------------------------------------
    def answering(self, hosts, latest=()):
        """True, False, or None when nothing ever answered so there is nothing to ask.

        When a VPN drops nmap does not stop, it reports the rest as filtered. So
        after every step, ask a port that is known to answer.
        """
        if self.args.own.get("no-check"):
            return None
        asked = False
        for host in hosts[:5] if len(hosts) <= 5 else hosts[::max(1, len(hosts) // 5)][:5]:
            everything = [host] + [h for h in latest if h["address"] == host["address"]]
            probe = self._probe(host, everything)
            if not probe:
                continue
            try:
                (_, nodes, _, _), _ = self.run(probe)
            except NmapError:
                asked = True        # nmap can fail outright when there is no route at all
                continue
            asked = True
            for node in nodes:
                back = xmlin.read_host(node)
                if "-sn" in probe or xmlin.ports_in(back, xmlin.ANSWERED):
                    return True
        return False if asked else None

    def _probe(self, host, seen):
        where = self._targets([host])
        for proto in ("tcp", "udp", "sctp"):
            for states in (("open",), ("closed", "unfiltered")):
                known = sorted(p for h in seen for _, p in xmlin.ports_in(h, states, proto))
                if known:
                    spec = {"tcp": "T:", "udp": "U:", "sctp": "S:"}[proto] + P.fmt(known[:3])
                    return self.args.base + self.args.scan_flags(proto) + ["-Pn", "-n", "-p", spec] + where
        if host["reason"] not in ("", "user-set") and not self.args.scan.get("tcp", "")[:1] in ("I", "b"):
            return self.args.base + self.args.discovery + ["-sn", "-n"] + where
        return None

    def wait_until_back(self, hosts, latest=()):
        limit = self.args.own.get("wait", 300)
        self.ui.lost(limit)
        deadline = time.time() + limit
        while time.time() < deadline:
            time.sleep(min(5, max(0.1, deadline - time.time())))
            if self.answering(hosts, latest):
                self.ui.back()
                return
        raise Lost

    # -- services, scripts, OS: once per host, only on ports worth asking --------
    def missing_details(self, state):
        if not self.args.detail:
            return []
        whole_host = any(a.startswith(("-O", "-A", "--traceroute")) for a in self.args.detail)
        return [h for h in known_hosts(state) if h["address"] not in state.details
                and (whole_host or xmlin.ports_in(h, ("open", "open|filtered")))]

    def one_detail(self, state, host):
        open_ports = xmlin.ports_in(host, ("open",))
        maybe = xmlin.ports_in(host, ("open|filtered",)) - open_ports
        if len(maybe) > 1000:
            self.ui.note(f"{len(maybe):,} ports on {host['address']} never replied (open|filtered), so "
                         "only the ones that did reply get a service check.")
            maybe = set()
        ask = open_ports | maybe
        closed = sorted(xmlin.ports_in(host, ("closed",), "tcp"))
        if closed and (not ask or any(a.startswith(("-O", "-A")) for a in self.args.detail)):
            ask = ask | {closed[0]}         # OS detection compares an open port with a closed one
        if not ask:
            state.add("detail", addr=host["address"], xml=_empty_host(host))
            return
        spec, flags = [], []
        for proto, mark in (("tcp", "T:"), ("udp", "U:"), ("sctp", "S:")):
            mine = {p for name, p in ask if name == proto}
            if mine:
                spec.append(mark + P.fmt(mine))
                flags += self.args.scan_flags(proto)
        self.ui.detail(host["address"], len(open_ports))
        named = [n["name"] for n in host["hostnames"] if n["type"] == "user"]
        for where in ([named[0]] if named else None, self._targets([host])):
            if not where:
                continue
            while True:
                try:
                    (_, nodes, _, _), _ = self.run(self.args.base + flags + self.args.detail +
                                                   ["-Pn", "-p", ",".join(spec)] + where)
                except NmapError:
                    if self.answering([host]) is not False:
                        raise
                    self.wait_until_back([host])
                    continue
                node = next((n for n in nodes if xmlin.read_host(n)["address"] == host["address"]), None)
                fresh = xmlin.read_host(node) if node is not None else None
                gone = not fresh or (open_ports and not xmlin.ports_in(fresh, ("open",)))
                if gone and self.answering([host]) is False:
                    self.wait_until_back([host])
                    continue
                break
            if node is not None:
                break       # otherwise the name now points somewhere else: use the address
        if node is None:
            raise NmapError(f"nmap gave no result for {host['address']}")
        state.add("detail", addr=host["address"], xml=ET.tostring(node, encoding="unicode"))


def _forget(host, proto, ports):
    """Drop some ports from one step's result, so they count as not scanned yet."""
    host["ports"] = {k: v for k, v in host["ports"].items()
                     if not (v["protocol"] == proto and v["port"] in ports)}
    for group in host["not_shown"]:
        listed = P.parse(group["ports"].get(proto, ""))
        if listed & ports:
            group["count"] -= len(listed & ports)
            group["ports"][proto] = P.fmt(listed - ports)


def _empty_host(host):
    node = ET.Element("host")
    ET.SubElement(node, "status", state="up", reason=host["reason"], reason_ttl="0")
    ET.SubElement(node, "address", addr=host["address"],
                  addrtype="ipv6" if ":" in host["address"] else "ipv4")
    return ET.tostring(node, encoding="unicode")


def known_hosts(state):
    """Hosts the first step found, with every port result so far."""
    return [host for host, _ in merge.hosts(state)]
