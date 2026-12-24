"""The resumap command."""

import glob
import json
import os
import shlex
import signal
import subprocess
import sys
import time

from . import __version__, output
from .args import UsageError, parse
from .runner import HostDown, Lost, NmapError, Runner, find_nmap
from .state import State, StateError, default_name
from .xmlin import clean

HELP = """\
resumap: nmap port scans that pick up where they stopped.

  resumap [nmap options] TARGET     scan; run the same command again to continue
  resumap --resume [FILE]           continue from a state file (default: the newest one here)
  resumap --status                  list the scans in this folder

Use nmap's own options as usual: -p, -sS, -sV, -sC, -A, -T4, --script, -iL, -oA ...

resumap's own options:
  -oJ FILE       write results as JSON ("-" for the screen)
  --jsonl        print events as JSON lines while the scan runs
  --fresh        start over instead of continuing
  --step N       ports per step (default: adjusts itself to about 30 seconds)
  --wait SECS    how long to wait if the target stops answering (default 300)
  --no-check     don't check that the target still answers after each step
  --state FILE   where to keep the state file

Exit codes: 0 finished, 1 error, 2 bad options, 3 target stopped answering, 130 stopped by you.
Only scan systems you own or have permission to test.
"""


class Stop(Exception):
    pass


class UI:
    """Progress for a person, or JSON lines for a program."""

    def __init__(self, jsonl, quiet_stdout):
        self.jsonl = jsonl
        self.out = sys.stderr if jsonl or quiet_stdout else sys.stdout
        self.live = self.out.isatty()
        self.began = None
        self.bar = False

    def say(self, text=""):
        if self.bar:
            self.out.write("\r\033[K")
            self.bar = False
        print(text, file=self.out, flush=True)

    def event(self, kind, **fields):
        if self.jsonl:
            print(json.dumps({"event": kind, **fields}), flush=True)

    def progress(self, done, total):
        if not self.live:
            return
        if self.began is None:
            self.began = (time.time(), done)
        then, base = self.began
        left = ""
        if done > base and time.time() - then > 3:
            secs = int((total - done) * (time.time() - then) / (done - base))
            left = f"  about {secs // 60}m {secs % 60:02d}s left" if secs >= 60 else f"  about {secs}s left"
        fill = int(24 * done / total)
        self.out.write(f"\r\033[K[{'#' * fill}{'.' * (24 - fill)}] {done / total:4.0%}  "
                       f"{int(done):,} of {total:,} ports{left}")
        self.out.flush()
        self.bar = True

    def step(self, done, total):
        self.event("progress", ports_done=done, ports_total=total)
        if self.live:
            self.progress(done, total)
        else:
            self.say(f"{done:,} of {total:,} ports done")

    def found(self, addr, proto, port):
        self.event("open", address=addr, protocol=proto, port=port)
        self.say(f"  open  {port}/{proto} on {addr}")

    def detail(self, addr, count):
        self.event("services", address=addr, open_ports=count)
        self.say(f"All ports done on {addr}. Looking closer at {count} open port{'' if count == 1 else 's'}...")

    def checking(self):
        self.say("Checking that the target still answers...")

    def note(self, text):
        self.event("note", text=text)
        self.say(text)

    def lost(self, limit):
        self.event("lost", waiting=limit)
        self.say("The target stopped answering (connection lost, or it is blocking you).\n"
                 "That step is not saved, because nmap would have called those ports filtered.\n"
                 f"Waiting up to {limit}s for it to come back. Ctrl+C is safe.")

    def back(self):
        self.began = None
        self.event("back")
        self.say("It answers again. Continuing.")


def _nmap_version(nmap):
    first = subprocess.run([nmap, "--version"], capture_output=True, text=True).stdout.split()
    return first[2] if len(first) > 2 else "unknown"


def _own_options_removed(argv):
    """The plain nmap command, for the files we write."""
    skip, out = False, []
    for i, arg in enumerate(argv):
        name = arg.split("=")[0]
        if skip:
            skip = False
        elif name in ("--step", "--wait", "--state", "-oJ"):
            skip = "=" not in arg
        elif name not in ("--fresh", "--jsonl", "--no-check"):
            out.append(arg)
    return out


def _status():
    files = sorted(glob.glob("resumap-*.state"), key=os.path.getmtime, reverse=True)
    if not files:
        print("No resumap scans in this folder.")
    for path in files:
        try:
            state = State.peek(path)
            done, total = state.counts()
            if not total:
                continue
        except (OSError, KeyError, ValueError):
            print(f"{path}\n  could not be read")
            continue
        where = "finished" if state.finished else f"{done / total:.0%} ({done:,} of {total:,} ports)"
        print(f"{path}\n  {where}, {len(state.seen)} open  |  nmap {clean(shlex.join(state.header['argv']))}")
    return 0


def _resume_file(name):
    if name:
        return name
    for path in sorted(glob.glob("resumap-*.state"), key=os.path.getmtime, reverse=True):
        try:
            if not State.peek(path).finished:
                return path
        except (OSError, KeyError, ValueError):
            continue
    raise StateError("no unfinished scan in this folder")


def _ago(stamp):
    secs = time.time() - stamp
    for size, name in ((86400, "day"), (3600, "hour"), (60, "minute")):
        if secs >= size:
            n = int(secs // size)
            return f"{n} {name}{'' if n == 1 else 's'} ago"
    return "just now"


def _open_state(parsed, runner, argv, ui):
    """The state to work on, and whether it already existed."""
    path = parsed.own.get("state") or default_name(parsed)
    if parsed.own.get("fresh") and os.path.lexists(path):
        os.replace(path, path + ".old")
    if not os.path.lexists(path):
        header = runner.plan()
        return State.create(path, {"argv": _own_options_removed(argv), "nmap": _nmap_version(runner.nmap),
                                   "resumap": __version__, "identity": parsed.identity(), **header}), False
    state = State.load(path)
    if state.header["identity"] != json.loads(json.dumps(parsed.identity())):
        raise StateError(f"{path} is from a different scan: nmap {shlex.join(state.header['argv'])}")
    if not state.finished:
        plan = runner.plan()
        if plan["types"] != state.header["types"]:
            raise StateError("this scan was started with different privileges, and mixing "
                             f"{'/'.join(state.header['types'].values())} and {'/'.join(plan['types'].values())} scan "
                             "results would be misleading. Continue it the way you started it "
                             "(with or without sudo), or use --fresh")
        if plan["ports"] != state.header["ports"]:
            raise StateError("nmap now picks different ports for this command (was it updated?). Use --fresh")
    return state, True


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    try:
        return _main(argv)
    except UsageError as err:
        print(f"resumap: {err}", file=sys.stderr)
        return 2
    except (NmapError, StateError) as err:
        print(f"resumap: {err}", file=sys.stderr)
        return 1
    except BrokenPipeError:
        # "resumap ... | head" closed the pipe. Stop quietly; the progress is saved.
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return 141
    except OSError as err:
        print(f"resumap: {err}", file=sys.stderr)
        return 1


def _main(argv):
    parsed = parse(argv)
    if parsed.own.get("help") or not argv:
        print(HELP, end="")
        return 0
    if parsed.own.get("version"):
        print(f"resumap {__version__}", flush=True)
        return subprocess.call([find_nmap(), "--version"])
    if parsed.own.get("status"):
        return _status()
    if "resume" in parsed.own:
        if parsed.targets or parsed.base or parsed.ports or parsed.detail or parsed.scan:
            raise UsageError("--resume takes the scan from the state file; leave out the nmap options")
        path = _resume_file(parsed.own["resume"])
        state = State.load(path)      # refuses files that belong to someone else
        state.close()
        now, argv = parsed, state.header["argv"]
        parsed = parse(argv)
        parsed.own.update({k: v for k, v in now.own.items() if k != "resume"}, state=path)
        parsed.outputs.update(now.outputs)
    if parsed.passthrough:
        return subprocess.call([find_nmap(), *argv])
    if not parsed.targets:
        raise UsageError("no target given (see resumap --help)")
    if parsed.own.get("step", 1) < 1 or parsed.own.get("wait", 0) < 0:
        raise UsageError("--step must be at least 1 and --wait can't be negative")

    ui = UI(parsed.own.get("jsonl", False), "-" in parsed.outputs.values())
    runner = Runner(parsed, ui)

    def stop(signum, _frame):
        # Only once: the cleanup below must not be interrupted halfway.
        for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            signal.signal(sig, signal.SIG_IGN)
        raise Stop
    old = {sig: signal.signal(sig, stop) for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)}
    state = None
    try:
        state, existed = _open_state(parsed, runner, argv, ui)
        return _run(state, existed, parsed, runner, ui)
    except Stop:
        if state is None:
            return 130
        _report_stop(state, parsed, ui, "Stopped.")
        return 130
    except NmapError as err:
        if state is not None and state.steps:
            _report_stop(state, parsed, ui, "nmap stopped with an error.")
        raise err
    except Lost:
        _report_stop(state, parsed, ui, "The target did not come back.")
        return 3
    except HostDown:
        path = state.path
        state.close()
        os.unlink(path)
        state = None
        ui.event("down")
        ui.say("No hosts are up, or they block nmap's ping. If you know it is up, add -Pn.")
        return 1
    finally:
        runner.close()
        if state:
            state.close()
        for sig, handler in old.items():
            signal.signal(sig, handler)


def _command(state):
    return "nmap " + shlex.join(state.header["argv"])


def _run(state, existed, parsed, runner, ui):
    done, total = state.counts()
    ui.event("start", state=state.path, ports_done=done, ports_total=total, resumed=existed)
    if state.finished:
        ui.say(f"This scan finished {_ago(state.finished)}. Showing the saved result; --fresh scans again.\n")
    else:
        if existed:
            ui.say(f"Continuing: {done:,} of {total:,} ports were already done, "
                   f"{len(state.seen)} open (last worked on {_ago(os.path.getmtime(state.path))}).")
            for addr, proto, port in sorted(state.seen):
                ui.say(f"  open  {port}/{proto} on {addr}")
        else:
            ui.say(f"resumap {__version__}, nmap {state.header['nmap']}: {total:,} ports. "
                   f"Progress is saved in {state.path}")
        runner.scan(state)
        ui.say()
    if "-" not in parsed.outputs.values():
        ui.say(output.text_report(state, parsed.open_only, parsed.own.get("reason", False)).rstrip())
    if state.unverified and not parsed.own.get("no-check"):
        ui.say("\nNote: nothing on the target ever answered during part of this scan, so resumap could not "
               "check the connection. If the VPN dropped, those ports would look filtered.")
    for path in output.write_all(state, parsed, _command(state)):
        ui.say(f"Saved {path}")
    for host in output.as_json(state, _command(state), parsed.open_only)["hosts"]:
        ui.event("host", **host)
    ui.event("finished")
    return 0


def _report_stop(state, parsed, ui, why):
    done, total = state.counts()
    ui.event("stopped", ports_done=done, ports_total=total)
    ui.say(f"\n{why} {done:,} of {total:,} ports are done and saved. "
           "Run the same command again to continue.")
    if state.steps:
        for path in output.write_all(state, parsed, _command(state)):
            ui.say(f"Saved what there is so far in {path}")
