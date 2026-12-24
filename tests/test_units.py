import json
import os
import shutil
import socket
import subprocess
import sys
import threading

import pytest

from resumap import args, cli, merge, output, ports, xmlin
from resumap.state import State, StateError, default_name

import xml.etree.ElementTree as ET


def test_port_lists_round_trip():
    assert ports.parse("1-3,80,443") == {1, 2, 3, 80, 443}
    assert ports.fmt({443, 2, 1, 3, 80}) == "1-3,80,443"
    assert ports.fmt(ports.parse("1-65535")) == "1-65535"
    assert ports.parse("") == set() and ports.fmt(set()) == ""


@pytest.mark.parametrize("line, want", [
    ("-sCV -T4 10.0.0.1", {"detail": ["-sC", "-sV"], "base": ["-T", "4"], "targets": ["10.0.0.1"]}),
    ("-p- -sS -sU h", {"ports": ["-p", "-"], "scan": {"tcp": "S", "udp": "U"}}),
    ("-sSUV h", {"scan": {"tcp": "S", "udp": "U"}, "detail": ["-sV"]}),
    ("-p 80 -p443 h", {"ports": ["-p", "80", "-p", "443"]}),
    ("--top-ports=50 h", {"ports": ["--top-ports", "50"]}),
    ("--min-rate 500 h", {"base": ["--min-rate", "500"], "targets": ["h"]}),
    ("--script vuln --script-args a=b h", {"detail": ["--script", "vuln", "--script-args", "a=b"]}),
    ("-Pn -PS22 h", {"discovery": ["-Pn", "-PS22"]}),
    ("-iL hosts.txt --exclude 10.0.0.9", {"targets": ["-iL", "hosts.txt", "--exclude", "10.0.0.9"]}),
    ("-A -O h", {"detail": ["-A", "-O"]}),
    ("-vv -d2 --stats-every 5s h", {"base": [], "targets": ["h"]}),
    ("-oA x h", {"outputs": {"xml": "x.xml", "normal": "x.nmap", "grepable": "x.gnmap", "json": "x.json"}}),
    ("-oXscan.xml -oJ - h", {"outputs": {"xml": "scan.xml", "json": "-"}}),
    ("-sI zombie h", {"base": ["-sI", "zombie"], "targets": ["h"]}),
    ("--open -r -6 h", {"open_only": True, "sequential": True, "base": ["-r", "-6"]}),
])
def test_nmap_options_are_sorted_correctly(line, want):
    got = vars(args.parse(line.split()))
    assert {k: got[k] for k in want} == want


@pytest.mark.parametrize("line", ["-sn h", "-sL h", "-iR 5", "-iL -", "--bogus h", "-p", "-oZ x h", "--step x h"])
def test_what_cannot_work_is_refused(line):
    with pytest.raises(args.UsageError):
        args.parse(line.split())


def test_output_files_do_not_change_which_scan_it_is():
    a, b, c = (args.parse(t.split()) for t in ("-p- h", "-p- h -oX a.xml", "-p 1-9 h"))
    assert default_name(a) == default_name(b) != default_name(c)


def host(address="10.0.0.1", **extra):
    return {"address": address, "status": "up", "reason": "reset", "hostnames": [], "ports": {},
            "not_shown": [], **extra}


def port(number, state="open"):
    return {f"tcp/{number}": {"port": number, "protocol": "tcp", "state": state, "reason": "syn-ack"}}


def closed(text):
    return [{"state": "closed", "count": len(ports.parse(text)), "ports": {"tcp": text}}]


@pytest.fixture
def state(tmp_path):
    made = State.create(str(tmp_path / "x.state"), {
        "argv": ["-p", "1-100", "10.0.0.1"], "nmap": "7.99", "ports": {"tcp": "1-100"},
        "types": {"tcp": "syn"}, "common": {}, "identity": []})
    yield made
    made.close()


def test_steps_add_up(state):
    state.add("step", proto="tcp", ports="1-50", secs=1, hosts=[host(ports=port(22), not_shown=closed("1-21,23-50"))])
    assert state.counts() == (50, 100) and state.remaining()["tcp"] == set(range(51, 101))
    state.add("step", proto="tcp", ports="51-100", secs=1, hosts=[host(ports=port(80), not_shown=closed("51-79,81-100"))])
    (merged, _), = merge.hosts(state)
    assert list(merged["ports"]) == ["tcp/22", "tcp/80"]
    assert merged["not_shown"] == [{"state": "closed", "count": 98, "ports": {"tcp": "1-21,23-79,81-100"}}]


def test_a_line_cut_off_by_a_crash_is_ignored(state):
    state.add("step", proto="tcp", ports="1-50", secs=1, hosts=[host()])
    os.write(state.fd, b'{"t":"step","proto":"tcp","ports":"51-1')
    state.close()
    again = State.load(state.path)
    assert again.counts() == (50, 100)
    again.add("step", proto="tcp", ports="51-60", secs=1, hosts=[host()])
    again.close()
    assert State.peek(state.path).counts() == (60, 100)


def test_state_files_are_private_and_symlinks_are_refused(state, tmp_path):
    assert os.stat(state.path).st_mode & 0o777 == 0o600
    link = tmp_path / "link.state"
    link.symlink_to(state.path)
    with pytest.raises(StateError):
        State.load(str(link))


def test_partial_xml_says_it_is_partial(state):
    state.add("step", proto="tcp", ports="1-50", secs=1, hosts=[host(ports=port(22), not_shown=closed("1-21,23-50"))])
    root = ET.fromstring(output.as_xml(state, "nmap x").split("\n", 2)[2])
    end = root.find("runstats/finished")
    assert end.get("exit") == "error" and "50 of 100" in end.get("errormsg")
    assert [p.get("portid") for p in root.findall("host/ports/port")] == ["22"]


def test_banners_cannot_send_escape_codes_to_the_terminal(state):
    nasty = port(22)
    nasty["tcp/22"]["service"] = {"name": "ssh", "product": "\x1b[2Jevil\x07"}
    state.add("step", proto="tcp", ports="1-100", secs=1, hosts=[host(ports=nasty)])
    assert "\x1b" not in output.text_report(state) and "\x07" not in output.text_report(state)


def test_script_tables_become_real_json():
    node = ET.fromstring('<host><status state="up"/><address addr="1.1.1.1" addrtype="ipv4"/><ports><port '
                         'protocol="tcp" portid="443"><state state="open"/><script id="cert" output="x"><table '
                         'key="subject"><elem key="cn">a.test</elem></table><table key="names"><elem>a</elem>'
                         '<elem>b</elem></table></script></port></ports></host>')
    script = xmlin.read_host(node)["ports"]["tcp/443"]["scripts"][0]
    assert script["data"] == {"subject": {"cn": "a.test"}, "names": ["a", "b"]}


needs_nmap = pytest.mark.skipif(not shutil.which("nmap"), reason="needs nmap")


@pytest.fixture
def listener():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    sock.listen()

    def loop():
        while True:
            try:
                sock.accept()[0].close()
            except OSError:
                return
    threading.Thread(target=loop, daemon=True).start()
    yield sock.getsockname()[1]
    sock.close()


@needs_nmap
def test_same_answer_as_plain_nmap(tmp_path, listener, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    span = f"{max(1, listener - 300)}-{min(65535, listener + 300)}"
    assert cli.main(["-n", "-sT", "-p", span, "--step", "100", "127.0.0.1", "-oJ", "ours.json"]) == 0
    subprocess.run(["nmap", "-n", "-sT", "-p", span, "127.0.0.1", "-oX", "theirs.xml"], check=True,
                   stdout=subprocess.DEVNULL)
    theirs = xmlin.read_host(ET.parse("theirs.xml").getroot().find("host"))
    ours = json.load(open("ours.json"))["hosts"][0]
    assert listener in {p["port"] for p in ours["ports"]}
    assert xmlin.ports_in(theirs, ("closed",)) >= {("tcp", p) for p in ports.parse(ours["not_shown"][0]["ports"]["tcp"])}
    capsys.readouterr()
    assert cli.main(["-n", "-sT", "-p", span, "127.0.0.1"]) == 0
    assert "This scan finished" in capsys.readouterr().out


@needs_nmap
def test_jsonl_keeps_stdout_clean(tmp_path, listener):
    done = subprocess.run([sys.executable, "-m", "resumap", "-n", "-sT", "-p", str(listener), "127.0.0.1", "--jsonl"],
                          cwd=tmp_path, env={**os.environ, "PYTHONPATH": os.path.dirname(os.path.dirname(__file__))},
                          capture_output=True, text=True)
    events = [json.loads(line) for line in done.stdout.splitlines()]
    assert events[0]["event"] == "start" and events[-1]["event"] == "finished"
    assert {"event": "open", "address": "127.0.0.1", "protocol": "tcp", "port": listener} in events


@needs_nmap
def test_bad_port_list_shows_nmaps_own_error(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    assert cli.main(["-p", "99999", "127.0.0.1"]) == 1
    assert "Ports specified must be between" in capsys.readouterr().err and os.listdir() == []


def test_missing_nmap_is_explained(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("PATH", str(tmp_path))
    assert cli.main(["127.0.0.1"]) == 1
    assert "nmap is not installed" in capsys.readouterr().err


@needs_nmap
def test_version_comes_first_and_a_closed_pipe_is_quiet(tmp_path):
    done = subprocess.run(f"{sys.executable} -m resumap --version | head -1", shell=True, cwd=tmp_path,
                          env={**os.environ, "PYTHONPATH": os.path.dirname(os.path.dirname(os.path.abspath(__file__)))},
                          capture_output=True, text=True)
    assert done.stdout.startswith("resumap ") and done.stderr == ""
