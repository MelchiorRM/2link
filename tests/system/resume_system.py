#!/usr/bin/env python3
"""System tests for resumed transfers (testing strategy §5: R1, R2, R9).

Runs two real `2link` programs on one machine, inside a private network
namespace, so `tc netem` can slow, delay and break the network without root
and without touching the machine's own network:

  R1  the receiver is killed (SIGKILL) at 10 %, 50 % and 99 % of a large file
      and started again; the sender's chat reconnects by itself.
  R2  the network goes silent (100 % loss) for longer than IDLE_TIMEOUT, like
      a Wi-Fi drop, then comes back.
  R9  the impairment matrix of §5.1: a file sent under each network condition.

Pass: every file arrives identical, no partial file is left, and (R1) the
bytes carried by the network stay within one request window (8 chunks) of the
file size per interruption.

Linux only; needs unprivileged user namespaces and the sch_netem module.
Not run in CI (it takes several minutes). Usage:

  python3 tests/system/resume_system.py build/release/apps/cli/2link
  python3 tests/system/resume_system.py BINARY --size-mib 256 --only R1
"""

import argparse
import filecmp
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

CHUNK = 256 * 1024
WINDOW = 8
ALICE_PORT, BOB_PORT = 47931, 47932

# §5.1, applied to every packet on the namespace's loopback (so each RTT sees
# the delay twice).
MATRIX = [
    ("baseline", []),
    ("20 ms ± 5 ms, 0.1 % loss", ["delay", "20ms", "5ms", "loss", "0.1%"]),
    ("100 ms, 1 % loss, 25 % reordering", ["delay", "100ms", "reorder", "25%", "loss", "1%"]),
    ("20 ms, 5 % loss", ["delay", "20ms", "loss", "5%"]),
]


def sh(*args):
    subprocess.run(args, check=True)


def netem(*params):
    """Sets the loopback's queueing discipline (empty: none)."""
    subprocess.run(["tc", "qdisc", "del", "dev", "lo", "root"], stderr=subprocess.DEVNULL)
    if params:
        sh("tc", "qdisc", "add", "dev", "lo", "root", "netem", *params)


def lo_bytes():
    stats = json.loads(subprocess.check_output(["ip", "-s", "-j", "link", "show", "lo"]))[0]["stats64"]
    return stats["tx"]["bytes"]


class Program:
    """One running `2link` with its output in a log file."""

    running = []  # killed when a case fails, so the next one starts clean

    def __init__(self, binary, args, log):
        self.log = log
        self.proc = subprocess.Popen([binary] + args, stdin=subprocess.PIPE,
                                     stdout=open(log, "w"), stderr=subprocess.STDOUT)
        Program.running.append(self)

    def text(self):
        with open(self.log, errors="replace") as f:
            return f.read()

    def wait_for(self, pattern, timeout=60):
        end = time.time() + timeout
        while time.time() < end:
            m = re.search(pattern, self.text())
            if m:
                return m
            if self.proc.poll() is not None:
                break
            time.sleep(0.05)
        raise RuntimeError(f"{self.log}: no {pattern!r} after {timeout} s\n" + self.text()[-2000:])

    def say(self, line):
        self.proc.stdin.write((line + "\n").encode())
        self.proc.stdin.flush()

    def quit(self):
        if self.proc.poll() is None:
            try:
                self.say("/quit")
                self.proc.wait(15)
            except (BrokenPipeError, subprocess.TimeoutExpired):
                self.proc.kill()
                self.proc.wait()

    def kill(self):  # like a crash: no goodbye, nothing flushed
        self.proc.kill()
        self.proc.wait()


class Setup:
    def __init__(self, binary, work):
        self.binary, self.work = binary, work
        self.dl = os.path.join(work, "downloads")
        self.runs = 0
        for d in ("alice", "bob", "downloads", "logs"):
            os.makedirs(os.path.join(work, d), exist_ok=True)

    def log(self, who):
        self.runs += 1
        return os.path.join(self.work, "logs", f"{self.runs:02d}-{who}.log")

    def pair(self):
        a = Program(self.binary, ["pair", "--listen", "--name", "alice", "--data-dir", self.work + "/alice",
                                  "--port", str(ALICE_PORT), "--no-discovery"], self.log("alice-pair"))
        a.wait_for("window open")
        b = Program(self.binary, ["pair", f"127.0.0.1:{ALICE_PORT}", "--name", "bob", "--data-dir",
                                  self.work + "/bob", "--port", str(BOB_PORT), "--no-discovery"], self.log("bob-pair"))
        a.wait_for("same code")
        b.wait_for("same code")
        a.say("y")
        b.say("y")
        a.wait_for("Paired with")
        b.wait_for("Paired with")
        a.proc.wait(10)
        b.proc.wait(10)

    def alice(self):  # the receiver; listens
        return Program(self.binary, ["chat", "bob", "--data-dir", self.work + "/alice", "--port", str(ALICE_PORT),
                                     "--no-discovery", "--download-dir", self.dl], self.log("alice"))

    def bob(self):  # the sender; dials alice and keeps reconnecting
        return Program(self.binary, ["chat", "alice", "--data-dir", self.work + "/bob", "--port", str(BOB_PORT),
                                     "--no-discovery", "--host", f"127.0.0.1:{ALICE_PORT}",
                                     "--download-dir", self.work + "/bob"], self.log("bob"))

    def make_file(self, mib):
        path = os.path.join(self.work, "movie.bin")
        if not os.path.exists(path) or os.path.getsize(path) != mib << 20:
            with open(path, "wb") as f:
                for _ in range(mib):
                    f.write(os.urandom(1 << 20))
        return path

    def check(self, src):
        got = os.path.join(self.dl, os.path.basename(src))
        ok = os.path.exists(got) and filecmp.cmp(src, got, shallow=False)
        left = [f for f in os.listdir(self.dl) if f.endswith(".part")]
        if os.path.exists(got):
            os.remove(got)
        if not ok:
            raise RuntimeError("received file differs from the source")
        if left:
            raise RuntimeError(f"partial files left: {left}")


def start_send(s, src):
    a, b = s.alice(), s.bob()
    a.wait_for("Connected")
    b.wait_for("Connected")
    b.say("/send " + src)
    a.wait_for("offers")
    a.say("/accept")
    b.wait_for(r"accepted, sending")
    return a, b


def percent(a):
    a.say("/transfers")
    time.sleep(0.05)
    m = re.findall(r"(\d+)%\s+receiving", a.text())
    return int(m[-1]) if m else 0


def r1(s, mib, at):
    """Kill the receiver at `at` %, start it again, let it resume."""
    src = s.make_file(mib)
    netem("rate", "200mbit")  # 25 MB/s: slow enough to stop at 99 %
    start = lo_bytes()
    a, b = start_send(s, src)
    while percent(a) < at:
        if "(received" in a.text():
            raise RuntimeError(f"finished before {at} %")
        time.sleep(0.05)
    a.kill()
    b.wait_for("interrupted")
    a = s.alice()
    a.wait_for(r"\(received", 600)
    b.wait_for(r"\(sent", 60)
    extra = lo_bytes() - start - (mib << 20)
    a.quit()
    b.quit()
    netem()
    s.check(src)
    # Encryption, framing and TCP add well under 1 %; the rest is re-sent data.
    limit = (mib << 20) // 100 + WINDOW * CHUNK
    if extra > limit:
        raise RuntimeError(f"{extra} bytes more than the file went over the network (limit {limit})")
    return f"resumed after kill -9; {extra / CHUNK:.1f} chunks of overhead and re-sent data (limit {limit / CHUNK:.0f})"


def r2(s, mib):
    """The network goes silent for longer than IDLE_TIMEOUT (45 s), then returns."""
    src = s.make_file(mib)
    netem("rate", "200mbit")
    a, b = start_send(s, src)
    while percent(a) < 30:
        time.sleep(0.05)
    netem("rate", "200mbit", "loss", "100%")
    t = time.time()
    a.wait_for("interrupted", 120)
    b.wait_for("interrupted", 120)
    noticed = time.time() - t
    netem("rate", "200mbit")
    a.wait_for(r"\(received", 600)
    b.wait_for(r"\(sent", 60)
    back = time.time() - t
    a.quit()
    b.quit()
    netem()
    s.check(src)
    return f"silence noticed after {noticed:.0f} s, file complete {back:.0f} s after the drop"


def r9(s, mib, params):
    src = s.make_file(mib)
    netem(*params) if params else netem()
    t = time.time()
    a, b = start_send(s, src)
    a.wait_for(r"\(received", 900)
    b.wait_for(r"\(sent", 60)
    took = time.time() - t
    a.quit()
    b.quit()
    netem()
    s.check(src)
    return f"{mib} MiB in {took:.0f} s"


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("binary")
    p.add_argument("--size-mib", type=int, default=1024, help="file size for R1 (default 1 GiB)")
    p.add_argument("--matrix-mib", type=int, default=8, help="file size for R9 (default 8 MiB)")
    p.add_argument("--only", choices=["R1", "R2", "R9"])
    p.add_argument("--keep", action="store_true", help="keep the work folder and logs")
    p.add_argument("--in-namespace", action="store_true", help=argparse.SUPPRESS)
    args = p.parse_args()
    binary = os.path.abspath(args.binary)

    if not args.in_namespace:  # start again inside a new user + network namespace
        cmd = ["unshare", "--user", "--map-root-user", "--net", sys.executable, os.path.abspath(__file__),
               "--in-namespace"] + sys.argv[1:]
        cmd[cmd.index(args.binary)] = binary
        sys.exit(subprocess.call(cmd))

    sh("ip", "link", "set", "lo", "up")
    sh("ip", "link", "set", "lo", "mtu", "1500")  # like Ethernet, not loopback's 64 KiB
    work = tempfile.mkdtemp(prefix="2link-system-")
    s = Setup(binary, work)
    cases = []
    if args.only in (None, "R1"):
        cases += [(f"R1 receiver killed at {at} %", lambda at=at: r1(s, args.size_mib, at)) for at in (10, 50, 99)]
    if args.only in (None, "R2"):
        cases.append(("R2 network silent until both sides notice", lambda: r2(s, min(args.size_mib, 256))))
    if args.only in (None, "R9"):
        cases += [(f"R9 {name}", lambda params=params: r9(s, args.matrix_mib, params)) for name, params in MATRIX]

    failures = 0
    try:
        s.pair()
        for name, run in cases:
            t = time.time()
            try:
                result = run()
                print(f"PASS  {name}: {result} ({time.time() - t:.0f} s)", flush=True)
            except Exception as e:  # noqa: BLE001 - report every case
                failures += 1
                netem()
                for prog in Program.running:
                    if prog.proc.poll() is None:
                        prog.kill()
                print(f"FAIL  {name}: {e}", flush=True)
                for f in os.listdir(s.dl):
                    os.remove(os.path.join(s.dl, f))
    finally:
        if args.keep or failures:
            print("work folder and logs:", work)
        else:
            shutil.rmtree(work, ignore_errors=True)
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
