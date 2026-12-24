"""The state file: one JSON record per line, only ever appended to.

Appending means a crash or a power cut can damage the last line at most, and a
damaged last line is ignored when the file is read back.
"""

import fcntl
import hashlib
import json
import os
import re
import time

from . import ports as P

FORMAT = 1


class StateError(Exception):
    pass


def default_name(parsed):
    digest = hashlib.sha256(json.dumps(parsed.identity()).encode()).hexdigest()[:8]
    first = next((t for t in parsed.targets if not t.startswith("-")), "list")
    return f"resumap-{re.sub(r'[^A-Za-z0-9.-]+', '_', first)[:40]}-{digest}.state"


def give_to_sudo_user(fd):
    """Under sudo, hand files back to the person who typed the command."""
    if os.geteuid() == 0 and os.environ.get("SUDO_UID", "").isdigit():
        try:
            os.fchown(fd, int(os.environ["SUDO_UID"]), int(os.environ.get("SUDO_GID", "-1")))
        except OSError:
            pass


def _records(text):
    for line in text.splitlines():
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        if isinstance(rec, dict):
            yield rec


class State:
    def __init__(self, path, fd, records):
        self.path, self.fd = path, fd
        self.header = {}
        self.done = {}      # protocol -> set of finished ports
        self.steps = []
        self.details = {}   # address -> host XML
        self.seen = set()   # open ports spotted in steps that never finished
        self.finished = None
        self.unverified = False
        for rec in records:
            self._apply(rec)

    # -- opening ---------------------------------------------------------
    @classmethod
    def create(cls, path, header):
        try:
            fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        except OSError as err:
            raise StateError(f"can't create {path}: {err.strerror}")
        give_to_sudo_user(fd)
        state = cls(path, fd, [])
        state._lock()
        state.add("header", format=FORMAT, created=time.time(), **header)
        return state

    @classmethod
    def load(cls, path):
        try:
            fd = os.open(path, os.O_RDWR | os.O_NOFOLLOW)
        except OSError as err:
            raise StateError(f"can't open {path}: {err.strerror}")
        me = {os.geteuid()}
        if os.environ.get("SUDO_UID", "").isdigit():
            me.add(int(os.environ["SUDO_UID"]))
        if os.fstat(fd).st_uid not in me:
            os.close(fd)
            raise StateError(f"{path} belongs to another user, and a state file decides what nmap runs. "
                             "Copy it first if you trust it")
        with os.fdopen(os.dup(fd), "r", encoding="utf-8", errors="replace") as handle:
            text = handle.read()
        state = cls(path, fd, _records(text))
        if state.header.get("format") != FORMAT:
            os.close(fd)
            raise StateError(f"{path} is not a resumap state file this version can read")
        os.lseek(fd, 0, os.SEEK_END)
        state._lock()
        if text and not text.endswith("\n"):
            os.write(fd, b"\n")
        return state

    @staticmethod
    def peek(path):
        """Read without locking, for --status."""
        with open(path, encoding="utf-8", errors="replace") as handle:
            return State(path, None, _records(handle.read()))

    def _lock(self):
        try:
            fcntl.flock(self.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise StateError(f"another resumap is already running this scan ({self.path})")

    # -- writing ---------------------------------------------------------
    def add(self, kind, **fields):
        rec = {"t": kind, **fields}
        data = (json.dumps(rec, separators=(",", ":")) + "\n").encode()
        while data:
            data = data[os.write(self.fd, data):]
        os.fsync(self.fd)
        self._apply(rec)

    def _apply(self, rec):
        kind = rec.get("t")
        if kind == "header":
            self.header = rec
        elif kind == "step":
            self.done.setdefault(rec["proto"], set()).update(P.parse(rec["ports"]))
            self.steps.append(rec)
            self.unverified |= not rec.get("checked", True)
        elif kind == "seen":
            self.seen.add((rec["addr"], rec["proto"], rec["port"]))
        elif kind == "detail":
            self.details[rec["addr"]] = rec["xml"]
        elif kind == "finished":
            self.finished = rec["at"]

    # -- reading ---------------------------------------------------------
    def wanted(self):
        return {proto: P.parse(text) for proto, text in self.header.get("ports", {}).items()}

    def remaining(self):
        return {proto: want - self.done.get(proto, set()) for proto, want in self.wanted().items()}

    def counts(self):
        total = sum(len(v) for v in self.wanted().values())
        return total - sum(len(v) for v in self.remaining().values()), total

    def close(self):
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None
