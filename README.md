# resumap

> nmap port scans that pick up where they stopped. Same nmap options, same results, but Ctrl+C, a crash or a dropped VPN no longer costs you the whole scan.

You start a full port scan, and at 80% the VPN drops. nmap can't continue a half-finished scan of a single host, so you start again from zero. resumap runs your installed nmap in steps, saves every finished step, and continues from there when you run the same command again.

![A scan surviving a dropped connection and Ctrl+C](docs/demo.gif)

## At a glance

| | |
|---|---|
| Kind | Original |
| Status | Active |
| Language | Python |
| Requires | Python 3.10+, nmap, Linux or macOS |
| Skill area | Recon and enumeration |
| License | MIT |

## Why

These requests are open on nmap's own tracker:

- [Resume an interrupted scan with only the remaining ports](https://github.com/nmap/nmap/issues/3403). `nmap --resume` only skips hosts it has completely finished, so for one host there is nothing to skip.
- [Keep the XML when a scan is stopped](https://github.com/nmap/nmap/issues/243), open since 2015. Stop nmap and the XML file is cut off with no results in it.
- [JSON output](https://github.com/nmap/nmap/issues/635), open since 2017.

There is also a quieter problem. When the connection drops, nmap does not stop. Ports that got no reply are reported as `filtered`, and nothing in the output tells you the network was the reason. A tool that only saved progress would save those wrong answers too.

## What this shows

- **It continues by itself.** Run the same command again. There is no session name to remember, and `--resume` picks up the newest unfinished scan if you forgot the command.
- **It does not trust a dead connection.** resumap keeps asking a port that is known to answer. If that port goes quiet, the current step is thrown away, resumap waits for the target to come back, and then it scans that step again.
- **It checks odd results twice.** If a host answers on most ports but a few are suddenly silent, those are scanned a second time before they are believed. In the test lab, a 1.5 second drop made plain nmap report 416 closed ports as filtered. resumap reported none.
- **It is still nmap.** nmap does all the scanning and even works out the port list, so `-p`, `--top-ports`, `-sS`, `-sU`, `-T4`, `-iL` and the rest mean what they always did.
- **Slow work runs once.** Ports come first. `-sV`, `-sC`, `--script`, `-O` and `-A` then run once per host, on the ports that turned out to be open.
- **You get results early.** Common ports are scanned first, and open ports are printed the moment nmap sees them.

## Requirements

- nmap on your PATH ([nmap.org/download](https://nmap.org/download))
- Python 3.10 or newer, no other packages
- Linux or macOS (tested on Linux only so far)

## Install

```bash
pipx install git+https://github.com/thecyberfarhan/resumap
```

## Usage

Write `resumap` where you would write `nmap`:

```bash
resumap -p- -sCV 10.0.0.5 -oA target
```

If it stops for any reason, run the same line again. For scan types that need root, use `sudo resumap ...` both times; the files still belong to you.

```bash
resumap --status       # scans in this folder and how far they got
resumap --resume       # continue the newest unfinished one
```

A finished scan is kept, so running the command again shows the saved result. Add `--fresh` to scan again.

### JSON

`-oJ FILE` writes one JSON document, and `-oA` includes it. Output from nmap scripts that support structured output becomes real JSON, not a block of text.

```bash
resumap -p- 10.0.0.5 -oJ - | jq '.hosts[].ports[] | select(.state=="open") | .port'
```

`--jsonl` prints one event per line while the scan is still running, for feeding other tools.

## Options

Everything nmap accepts for a port scan, plus:

| Option | What it does |
|---|---|
| `-oJ FILE` | Write JSON (`-` for the screen) |
| `--jsonl` | Print live events as JSON lines; messages for people go to stderr |
| `--resume [FILE]` | Continue from a state file, by default the newest unfinished one here |
| `--status` | List the scans in this folder |
| `--fresh` | Start over |
| `--step N` | Ports per step. By default resumap aims for steps of about 30 seconds |
| `--wait SECS` | How long to wait for a target that stopped answering (default 300) |
| `--no-check` | Skip the connection checks |
| `--state FILE` | Where to keep the state file |

Exit codes: `0` finished, `1` error, `2` bad options, `3` the target stopped answering, `130` stopped by you.

## How it works

1. nmap is asked which ports the command means. No packets are sent for this.
2. The first step scans the most common ports. After that, each step is sized from the speed of the one before.
3. After each step, and every 5 seconds during long ones, a port that has already answered is asked again. A step is only saved if the target is still there.
4. Each saved step is one line added to a `.state` file in the current folder. The file is only ever added to, so a crash can damage the last line at most, and a damaged line is ignored.
5. When all ports are done, version detection and scripts run on the open ones.
6. The steps are merged into normal, XML, grepable and JSON output. If you stop early, the files are still written and marked as incomplete.

## Limits

- It is slightly slower. A full TCP scan over a simulated 40 ms link took about 16 seconds against 12 for plain nmap, and 46 against 44 when limited to 1,500 packets a second.
- What you can lose is the step that was running, normally about 30 seconds of work. Very large target ranges make the first step longer.
- If nothing on the target ever answers, there is nothing to ask, so the connection can't be checked. resumap says so at the end.
- On a host that filters most of its ports, a very short drop inside one step can still go unnoticed.
- `-sn`, `-sL`, `-sO` and `-iR` are not port scans that can be continued. Use nmap for those.
- Version detection and scripts restart per host, not per port.

## Testing

```bash
pip install pytest && python3 -m pytest
```

45 tests. Nine of them build a private network with a small target machine inside it, start real scans, and then press Ctrl+C, use `kill -9`, cut the link or drop the replies. Every scan must still end with all ports accounted for and no false `filtered`. These need Linux user namespaces and are skipped elsewhere. The XML is validated against nmap's own DTD.

## Responsible use

Only scan systems you own or have written permission to test. resumap sends the same traffic nmap would, plus a few extra packets to check the connection.

resumap is an independent project and is not affiliated with the Nmap Project. It does not include nmap; it runs the copy you installed.

## License

MIT. See [LICENSE](LICENSE).
