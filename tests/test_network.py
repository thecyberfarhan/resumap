"""Real nmap against a real target whose connection we can cut. Needs Linux user namespaces."""

import json
import os
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
INSIDE = ["unshare", "-Urn", "--fork", "--pid", "--mount-proc"]
ALL_OPEN = {22, 80, 443, 8080, 31337, 60000}
DTD = "/usr/share/nmap/nmap.dtd"


def _namespaces():
    try:
        return bool(shutil.which("nmap")) and subprocess.run([*INSIDE, "true"], capture_output=True).returncode == 0
    except OSError:
        return False


if not _namespaces():
    if os.environ.get("RESUMAP_NEED_LAB"):
        raise RuntimeError("the network tests must run here, but nmap or user namespaces are missing")
    pytest.skip("needs nmap and Linux user namespaces", allow_module_level=True)


@pytest.fixture(scope="module")
def lab():
    """Run every scenario at once, each in its own network."""
    from lab_cases import CASES

    def one(name):
        done = subprocess.run([*INSIDE, sys.executable, os.path.join(HERE, "lab_cases.py"), name],
                              capture_output=True, text=True, timeout=110)
        try:
            return json.loads(done.stdout.splitlines()[-1])
        except (IndexError, ValueError):
            return {"error": done.stdout[-1500:] + done.stderr[-1500:]}
    names = [c.__name__ for c in CASES]
    with ThreadPoolExecutor(4) as pool:
        results = dict(zip(names, pool.map(one, names)))
    return lambda name: results[name] if "error" not in results[name] else pytest.fail(results[name]["error"])


def open_ports(doc, host=0):
    return {p["port"] for p in doc["hosts"][host]["ports"] if p["state"] == "open"}


def silent(doc):
    return sum(g["count"] for h in doc["hosts"] for g in h["not_shown"] if g["state"] == "filtered")


def complete(doc, total=65535):
    host = doc["hosts"][0]
    assert doc["complete"] and doc["ports_done"] == total
    assert len(host["ports"]) + sum(g["count"] for g in host["not_shown"]) == total
    assert silent(doc) == 0


def test_ctrl_c_then_same_command(lab):
    got = lab("ctrl_c")
    assert got["first"]["exit"] == 130 and got["leftover"] == "0"
    assert not got["partial"]["complete"] and 5000 <= got["partial"]["ports_done"] < 65535
    assert {22, 80} <= open_ports(got["partial"])
    assert got["again"]["exit"] == 0 and "ports were already done" in got["again"]["out"]
    complete(got["json"])
    assert open_ports(got["json"]) == ALL_OPEN


def test_kill_9_loses_nothing_and_leaves_no_nmap_behind(lab):
    got = lab("killed")
    assert got["leftover"] == "0"
    assert "ports were already done" in got["again"]["out"]
    complete(got["json"])
    assert open_ports(got["json"]) == ALL_OPEN


def test_dead_vpn_is_noticed_and_nothing_false_is_saved(lab):
    got = lab("vpn_drop")
    assert got["first"]["exit"] == 3 and "stopped answering" in got["first"]["out"]
    assert got["took"] < 40
    assert silent(got["partial"]) == 0 and got["partial"]["ports_done"] < 40000
    assert got["again"]["exit"] == 0
    complete(got["json"], 40000)


def test_cable_out_and_back_in(lab):
    got = lab("cable_out")
    assert "It answers again" in got["first"]["out"]
    complete(got["json"])
    assert open_ports(got["json"]) == ALL_OPEN


def test_short_drop_inside_one_step(lab):
    complete(lab("blip")["json"])


def test_services_and_file_formats(lab, tmp_path):
    got = lab("services")
    ports = {(p["protocol"], p["port"]): p for p in got["json"]["hosts"][0]["ports"]}
    assert ports["tcp", 22]["service"]["product"] == "OpenSSH"
    assert ports["tcp", 22]["service"]["version"] == "9.6"
    assert ports["udp", 5351]["state"] == "closed"
    assert "22/open/tcp//ssh//OpenSSH 9.6" in got["gnmap"]
    if shutil.which("xmllint") and os.path.exists(DTD):
        path = tmp_path / "out.xml"
        path.write_text(got["xml"])
        subprocess.run(["xmllint", "--noout", "--dtdvalid", DTD, str(path)], check=True)


def test_two_hosts(lab):
    doc = lab("two_hosts")["json"]
    assert [h["address"] for h in doc["hosts"]] == ["10.99.0.2", "10.99.0.3"]
    assert open_ports(doc, 0) == open_ports(doc, 1) == {22, 80, 443}


def test_no_host_up_leaves_no_state_file(lab):
    got = lab("nobody_home")
    assert got["first"]["exit"] == 1 and "-Pn" in got["first"]["out"] and got["files"] == []


def test_same_scan_twice_at_once_is_refused(lab):
    got = lab("locked")
    assert got["second"]["exit"] == 1 and "already running" in got["second"]["out"]
    assert got["first"]["exit"] == 130
