"""Split an nmap command line into the parts resumap has to treat differently.

Everything is passed on to nmap. resumap only needs to know which options pick
ports, which name targets, which ask for slow per-service work (-sV, scripts,
-O) and which write files, because those run at different times.
"""

NOARG = """adler32 allports append-output badsum defeat-icmp-ratelimit defeat-rst-ratelimit
deprecated-xml-osclass disable-arp-ping discovery-ignore-rst ff fuzzy help iflist log-errors nogcc
noninteractive no-stylesheet open osscan-guess osscan-limit packet-trace privileged randomize-hosts
reason release-memory resolve-all rH script-trace script-updatedb send-eth send-ip system-dns thc
traceroute unique unprivileged verbose version-all version-light version version-trace vv webxml
debug""".split()
WITHARG = """datadir data-length data data-string dns-servers excludefile exclude-ports exclude
host-timeout iL initial-rtt-timeout ip-options iR max-hostgroup max-os-tries max-parallelism max-rate
max-retries max-rtt-timeout max-scan-delay min-hostgroup min-parallelism min-rate min-rtt-timeout mtu
nsock-engine oA oG oH oM oN oS oX port-ratio proxies proxy resume route-dst scan-delay scanflags
script-args-file script-args script-help script script-timeout servicedb sI source-port spoof-mac
stats-every stylesheet timing top-ports ttl versiondb version-intensity""".split()
LONG = {**{n: False for n in NOARG}, **{n: True for n in WITHARG}}

# Short options: flags, those with an optional attached value, those that need a value.
SHORT_FLAG, SHORT_OPT, SHORT_VAL = "46AFfhnqRrV", "dOPsv", "bDegiMmopST"

PORTS = {"top-ports", "port-ratio", "exclude-ports"}
TARGETS = {"iL", "iR", "exclude", "excludefile", "randomize-hosts", "resolve-all", "unique"}
DETAIL = {"fuzzy", "osscan-guess", "osscan-limit", "max-os-tries", "script", "script-args",
          "script-args-file", "script-timeout", "script-trace", "traceroute", "version-all",
          "version-light", "version-intensity", "version-trace", "allports"}
DROPPED = {"append-output", "deprecated-xml-osclass", "debug", "log-errors", "noninteractive",
           "no-stylesheet", "packet-trace", "stats-every", "stylesheet", "verbose", "vv", "webxml"}
PASSTHROUGH = {"iflist", "script-help", "script-updatedb"}
NOT_PORT_SCANS = {"n": "-sn", "P": "-sP", "L": "-sL", "O": "-sO"}


class UsageError(Exception):
    pass


class Parsed:
    def __init__(self):
        self.own = {}          # resumap's own options
        self.base = []         # sent with every nmap run
        self.ports = []        # -p and friends
        self.discovery = []    # -P*
        self.targets = []      # target words plus -iL/--exclude
        self.detail = []       # -sV, -sC, --script, -O, -A, --traceroute
        self.scan = {}         # protocol -> scan letter, e.g. {"tcp": "S"}
        self.outputs = {}      # xml/normal/grepable/json -> path
        self.open_only = False
        self.sequential = False
        self.passthrough = False

    def identity(self):
        """What makes two commands the same scan. Output files do not."""
        return [self.base, self.ports, self.discovery, self.targets, self.detail,
                sorted(self.scan.items())]

    def scan_flags(self, proto):
        letter = self.scan.get(proto)
        # -sI and -b are already in base, with their values.
        return [f"-s{letter}"] if letter and letter not in "Ib" else []


OWN_VALUE = {"step": int, "wait": int, "state": str}
OWN_FLAG = {"fresh", "status", "jsonl", "no-check"}


def _long_name(word):
    """The nmap long option a word means, allowing the short forms getopt allows."""
    if word in LONG:
        return word
    hits = [n for n in LONG if n.startswith(word)] if len(word) > 2 else []
    return hits[0] if len(hits) == 1 else None


def parse(argv):
    out, i = Parsed(), 0
    argv = list(argv)

    def value(name, attached):
        nonlocal i
        if attached is not None:
            return attached
        i += 1
        if i >= len(argv):
            raise UsageError(f"{name} needs a value")
        return argv[i]

    while i < len(argv):
        arg = argv[i]
        if not arg.startswith("-") or arg == "-":
            out.targets.append(arg)
            i += 1
            continue
        word, eq, attached = arg.lstrip("-").partition("=")
        attached = attached if eq else None
        if arg.startswith("--") and word in OWN_FLAG:
            out.own[word] = True
        elif arg.startswith("--") and word in OWN_VALUE:
            text = value(arg, attached)
            try:
                out.own[word] = OWN_VALUE[word](text)
            except ValueError:
                raise UsageError(f"--{word} needs a number, not {text!r}")
        elif arg == "--resume" or arg.startswith("--resume="):
            # A file name is optional: without one, the newest unfinished scan here.
            if attached is None and i + 1 < len(argv) and not argv[i + 1].startswith("-"):
                i += 1
                attached = argv[i]
            out.own["resume"] = attached or ""
        elif arg == "-oJ" or arg.startswith("-oJ="):
            out.outputs["json"] = value("-oJ", attached)
        else:
            name = _long_name(word)
            if name:
                _long(out, name, value(f"--{name}", attached) if LONG[name] else None)
            elif arg.startswith("--"):
                raise UsageError(f"nmap has no option {arg}")
            else:
                _short(out, arg, value)
        i += 1
    return out


def _output(out, kind, path):
    if kind == "A":
        for name, ext in (("xml", "xml"), ("normal", "nmap"), ("grepable", "gnmap"), ("json", "json")):
            out.outputs[name] = f"{path}.{ext}"
    elif kind in "XNGM":
        out.outputs[{"X": "xml", "N": "normal"}.get(kind, "grepable")] = path
    else:
        raise UsageError(f"-o{kind} is not supported; use -oX, -oN, -oG, -oA or -oJ")


def _long(out, name, val):
    words = [f"--{name}"] + ([val] if val is not None else [])
    if name == "help":
        out.own["help"] = True
    elif name == "version":
        out.own["version"] = True
    elif name in PASSTHROUGH:
        out.passthrough = True
    elif name in ("oA", "oG", "oH", "oM", "oN", "oS", "oX"):
        _output(out, name[1], val)
    elif name in DROPPED:
        pass
    elif name == "open":
        out.open_only = True
    elif name == "reason":
        out.own["reason"] = True
    elif name in PORTS:
        out.ports += words
    elif name in TARGETS:
        if name == "iL" and val == "-":
            raise UsageError("-iL - can't be resumed, because the list is gone next time; use a file")
        if name == "iR":
            raise UsageError("-iR picks new random targets every time, so it can't be resumed")
        out.targets += [f"-{name}" if name == "iL" else f"--{name}"] + words[1:]
    elif name in DETAIL:
        out.detail += words
    elif name == "sI":
        out.scan["tcp"] = "I"
        out.base += ["-sI", val]
    else:
        out.base += words


def _short(out, arg, value):
    text = arg[1:]
    while text:
        opt, text = text[0], text[1:]
        if opt in SHORT_VAL:
            _short_value(out, opt, value(f"-{opt}", text or None))
            return
        if opt in SHORT_OPT:
            _short_optional(out, opt, text)
            return
        if opt not in SHORT_FLAG:
            raise UsageError(f"nmap has no option -{opt} (in {arg})")
        if opt == "A":
            out.detail.append("-A")
        elif opt == "F":
            out.ports.append("-F")
        elif opt == "h":
            out.own["help"] = True
        elif opt == "V":
            out.own["version"] = True
        elif opt == "r":
            out.sequential = True
            out.base.append("-r")
        elif opt != "q":
            out.base.append(f"-{opt}")


def _short_value(out, opt, val):
    if opt == "p":
        out.ports += ["-p", val]
    elif opt == "o":
        _output(out, val[:1], val[1:])
    elif opt == "b":
        out.scan["tcp"] = "b"
        out.base += ["-b", val]
    elif opt == "i":
        raise UsageError("use -iL FILE for a target list")
    else:
        out.base += [f"-{opt}", val]


def _short_optional(out, opt, text):
    if opt == "O":
        out.detail.append(f"-O{text}")
    elif opt == "P":
        out.discovery.append(f"-P{text}")
    elif opt == "s":
        for letter in text:
            if letter in NOT_PORT_SCANS:
                raise UsageError(f"{NOT_PORT_SCANS[letter]} is not a port scan, so there is nothing "
                                 "to resume; run nmap itself")
            if letter in "VC":
                out.detail.append(f"-s{letter}")
            elif letter == "U":
                out.scan["udp"] = "U"
            elif letter in "YZ":
                out.scan["sctp"] = letter
            else:
                out.scan["tcp"] = letter
    # -v and -d are dropped: resumap sets its own verbosity to follow the scan.
