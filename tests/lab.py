"""A target machine in its own network namespace, so tests can cut the cable.

Run through `unshare -Urn` (no root needed). The scanner is 10.99.0.1 and the
target 10.99.0.2. Nothing leaves this computer.
"""

import subprocess
import time

TARGET, SECOND = "10.99.0.2", "10.99.0.3"
OPEN = (22, 80, 443, 8080, 31337, 60000)

SERVERS = f"""
import socket, threading, time
def serve(port):
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", port)); s.listen(50)
    while True:
        c, _ = s.accept()
        try:
            if port == 22: c.sendall(b"SSH-2.0-OpenSSH_9.6\\r\\n")
            c.settimeout(0.3); c.recv(200)
            if port in (80, 8080):
                c.sendall(b"HTTP/1.0 200 OK\\r\\nServer: lab\\r\\n\\r\\n<title>lab page</title>")
        except OSError: pass
        c.close()
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.bind(("0.0.0.0", 5353))
def echo():
    while True:
        d, a = u.recvfrom(2000); u.sendto(b"x" + d, a)
threading.Thread(target=echo, daemon=True).start()
for p in {OPEN!r}: threading.Thread(target=serve, args=(p,), daemon=True).start()
print("up", flush=True); time.sleep(600)
"""


def sh(*cmd):
    subprocess.run(cmd, check=True)


class Lab:
    def __init__(self):
        self.box = subprocess.Popen(["unshare", "-n", "python3", "-c",
                                     "import sys;print('ns',flush=True);sys.stdin.read()"],
                                    stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        self.box.stdout.readline()
        self.inside = ["nsenter", "-t", str(self.box.pid), "-n"]
        sh("ip", "link", "set", "lo", "up")
        sh("ip", "link", "add", "v0", "type", "veth", "peer", "name", "v1")
        sh("ip", "link", "set", "v1", "netns", str(self.box.pid))
        sh("ip", "addr", "add", "10.99.0.1/24", "dev", "v0")
        sh("ip", "link", "set", "v0", "up")
        sh(*self.inside, "ip", "addr", "add", f"{TARGET}/24", "dev", "v1")
        sh(*self.inside, "ip", "addr", "add", f"{SECOND}/24", "dev", "v1")
        sh(*self.inside, "ip", "link", "set", "lo", "up")
        sh(*self.inside, "ip", "link", "set", "v1", "up")
        # Linux limits ICMP "port unreachable" replies, which makes closed UDP ports take minutes.
        sh(*self.inside, "sh", "-c", "echo 0 > /proc/sys/net/ipv4/icmp_ratelimit; "
                                     "echo 100000 > /proc/sys/net/ipv4/icmp_msgs_per_sec 2>/dev/null || true")
        self.servers = subprocess.Popen([*self.inside, "python3", "-c", SERVERS],
                                        stdout=subprocess.PIPE, text=True)
        self.servers.stdout.readline()
        time.sleep(0.3)

    def vpn_drops(self):
        """The target silently stops answering, like a dead tunnel."""
        sh(*self.inside, "ip", "route", "add", "blackhole", "10.99.0.1/32")

    def vpn_returns(self):
        sh(*self.inside, "ip", "route", "del", "blackhole", "10.99.0.1/32")

    def cable_out(self):
        sh("ip", "link", "set", "v0", "down")

    def cable_in(self):
        sh("ip", "link", "set", "v0", "up")
        time.sleep(0.5)

    def close(self):
        self.servers.kill()
        self.box.kill()
