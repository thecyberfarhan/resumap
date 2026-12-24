"""One scenario per run, inside a private network. Prints a JSON result on the last line.

    unshare -Urn --fork --pid --mount-proc python3 tests/lab_cases.py vpn_drop
"""

import json
import os
import signal
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from lab import TARGET, Lab  # noqa: E402

ENV = {**os.environ, "PYTHONPATH": os.path.dirname(HERE)}
CMD = [sys.executable, "-u", "-m", "resumap", "-n"]


def start(*args):
    return subprocess.Popen([*CMD, *args], env=ENV, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)


def wait_for(proc, text, lines):
    """Read output until a line contains this text."""
    for line in proc.stdout:
        lines.append(line)
        if text in line:
            return
    raise SystemExit(f"never saw {text!r} in: {''.join(lines)}")


def finish(proc, lines):
    lines.append(proc.communicate(timeout=50)[0])
    return {"exit": proc.returncode, "out": "".join(lines)}


def run(*args):
    return finish(start(*args), [])


def result(path="out.json"):
    with open(path) as handle:
        return json.load(handle)


def ctrl_c(lab):
    args = ("-p-", TARGET, "--max-rate", "15000", "--step", "4000", "-oA", "out")
    proc, lines = start(*args), []
    wait_for(proc, "5,000 of", lines)
    proc.send_signal(signal.SIGINT)
    first = finish(proc, lines)
    partial = result()
    leftover = subprocess.run(["pgrep", "-c", "nmap"], capture_output=True, text=True).stdout.strip()
    return {"first": first, "partial": partial, "leftover": leftover, "again": run(*args), "json": result()}


def killed(lab):
    proc, lines = start("-p-", TARGET, "--max-rate", "15000", "--step", "4000"), []
    wait_for(proc, "5,000 of", lines)
    proc.kill()
    proc.communicate()
    time.sleep(1)
    leftover = subprocess.run(["pgrep", "-c", "nmap"], capture_output=True, text=True).stdout.strip()
    again = subprocess.run([*CMD[:-1], "--resume", "-oJ", "out.json"], env=ENV, capture_output=True, text=True)
    return {"leftover": leftover, "again": {"exit": again.returncode, "out": again.stdout + again.stderr},
            "json": result()}


def vpn_drop(lab):
    """The link dies for good: stop soon, save nothing false, then finish after it is back."""
    args = ("-p", "1-40000", TARGET, "--max-rate", "8000", "--max-retries", "1", "--wait", "1", "-oJ", "out.json")
    proc, lines = start(*args), []
    wait_for(proc, " of 40,000", lines)
    time.sleep(0.5)
    lab.vpn_drops()
    then = time.time()
    first = finish(proc, lines)
    took, partial = time.time() - then, result()
    lab.vpn_returns()
    return {"first": first, "took": took, "partial": partial, "again": run(*args), "json": result()}


def cable_out(lab):
    proc, lines = start("-p-", TARGET, "--max-rate", "13000", "--step", "4000", "-oJ", "out.json"), []
    wait_for(proc, "5,000 of", lines)
    lab.cable_out()
    wait_for(proc, "stopped answering", lines)
    lab.cable_in()
    return {"first": finish(proc, lines), "json": result()}


def blip(lab):
    """A drop that starts and ends inside one step."""
    proc, lines = start("-p-", TARGET, "--max-rate", "4000", "--max-retries", "1", "--step", "40000",
                        "-oJ", "out.json"), []
    wait_for(proc, "1,000 of", lines)
    time.sleep(3)
    lab.vpn_drops()
    time.sleep(1.5)
    lab.vpn_returns()
    return {"first": finish(proc, lines), "json": result()}


def services(lab):
    got = run("-sS", "-sU", "-sV", "-p", "T:22,81-90,U:5350-5352", TARGET, "-oA", "out")
    with open("out.xml") as xml, open("out.gnmap") as gnmap:
        return {"first": got, "json": result(), "xml": xml.read(), "gnmap": gnmap.read()}


def two_hosts(lab):
    got = run("-p", "1-1500", "10.99.0.2-4", "-oJ", "out.json")
    return {"first": got, "json": result()}


def nobody_home(lab):
    got = run("10.99.0.77")
    return {"first": got, "files": os.listdir(".")}


def locked(lab):
    args = ("-p-", TARGET, "--max-rate", "9000")
    proc, lines = start(*args), []
    wait_for(proc, "1,000 of", lines)
    second = run(*args)
    proc.terminate()
    return {"second": second, "first": finish(proc, lines)}


CASES = [ctrl_c, killed, vpn_drop, cable_out, blip, services, two_hosts, nobody_home, locked]

if __name__ == "__main__":
    lab = Lab()
    try:
        with tempfile.TemporaryDirectory() as folder:
            os.chdir(folder)
            print(json.dumps(globals()[sys.argv[1]](lab)))
            os.chdir("/")
    finally:
        lab.close()
