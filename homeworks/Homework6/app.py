#!/usr/bin/env python3
"""Network traffic analyzer and visualizer built on scapy.

Captures packets on an interface for a configurable duration, parses
Ethernet/ARP/IP/TCP/UDP/ICMP/DNS/HTTP, prints a running summary of top talkers
and per-protocol totals, flags anomalies (spikes, possible exfiltration,
intrusion attempts) and saves a dashboard image.

Capturing live traffic normally requires root/CAP_NET_RAW:
    sudo .venv/bin/python app.py --interface eth0 --duration 30
Offline analysis of a capture file is also supported:
    .venv/bin/python app.py --pcap capture.pcap
"""
import argparse
import getpass
import io
import ipaddress
import os
import re
import statistics
import sys
import threading
import time
from collections import defaultdict
from datetime import datetime, timezone

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from scapy.all import (  # noqa: E402
    ARP, DNS, DNSQR, ICMP, IP, IPv6, TCP, UDP, AsyncSniffer, PcapReader, Raw,
    conf, get_if_list,
)

# ---- security limits ----
MAX_DURATION = 3600            # longest allowed live capture (s)
MAX_TRACKED_KEYS = 20_000      # cap per tracking table (memory-exhaustion guard)
MAX_TIMELINE_SECS = 7200       # cap on per-second buckets kept / plotted
MAX_PCAP_BYTES = 200 * 1024 * 1024
MAX_PCAP_PACKETS = 1_000_000
MAX_PAYLOAD_INSPECT = 4096     # bytes of payload ever examined
MAX_FILTER_LEN = 256
FILTER_RE = re.compile(r"^[A-Za-z0-9 .:/()!&|<>=\-_\[\]]*$")
IMAGE_EXTS = {".png": "png", ".jpg": "jpg", ".jpeg": "jpg"}

SERVICES = {
    20: "FTP-data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    67: "DHCP", 68: "DHCP", 80: "HTTP", 110: "POP3", 123: "NTP", 143: "IMAP",
    443: "HTTPS", 445: "SMB", 465: "SMTPS", 587: "SMTP-sub", 993: "IMAPS",
    995: "POP3S", 1433: "MSSQL", 3306: "MySQL", 3389: "RDP", 5353: "mDNS",
    5432: "PostgreSQL", 8080: "HTTP-alt", 8443: "HTTPS-alt",
}
HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ", b"OPTIONS ", b"PATCH ")
CRED_RE = re.compile(rb"(password|passwd|pwd|authorization:\s*basic|api[_-]?key)=?", re.I)
SENSITIVE_PORTS = {22, 23, 3389, 445, 1433, 3306, 5432}


def sanitize(text, limit=80):
    """Neutralise attacker-controlled text (ANSI escapes, newlines, etc.) before it
    is stored or printed to the terminal / logs."""
    if isinstance(text, bytes):
        text = text.decode("latin-1", "replace")
    return re.sub(r"[^\x20-\x7e]", "?", str(text))[:limit]


def redact_request_line(line):
    """Drop query strings, which commonly carry tokens/passwords."""
    return re.sub(r"\?\S*", "?[redacted]", line)


class BoundedDict(defaultdict):
    """defaultdict that stops accepting new keys beyond a cap, so a flood of
    spoofed addresses/ports cannot exhaust memory."""

    def __init__(self, factory, cap=MAX_TRACKED_KEYS):
        super().__init__(factory)
        self.cap = cap
        self.dropped = 0

    def __missing__(self, key):
        value = self.default_factory()
        if len(self) < self.cap:
            super().__setitem__(key, value)
        return value

    def __setitem__(self, key, value):
        if key not in self and len(self) >= self.cap:
            self.dropped += 1
            return
        super().__setitem__(key, value)


def service_for(proto, sport, dport):
    for p in (dport, sport):
        if p in SERVICES:
            return SERVICES[p]
    return f"{proto}/{min(sport, dport)}" if sport is not None else proto


def is_private(ip):
    try:
        a = ipaddress.ip_address(ip)
        return a.is_private or a.is_multicast or a.is_link_local or a.is_loopback
    except ValueError:
        return True


class Analyzer:
    def __init__(self, args):
        self.args = args
        self.lock = threading.Lock()
        self.start = time.time()
        self.total_pkts = 0
        self.total_bytes = 0
        self.proto = defaultdict(lambda: [0, 0])          # name -> [pkts, bytes]
        self.src_bytes = BoundedDict(int)
        self.src_pkts = BoundedDict(int)
        self.dst_bytes = BoundedDict(int)
        self.service = BoundedDict(int)                   # app/service -> bytes
        self.user_agents = BoundedDict(int)               # HTTP UA -> bytes
        self.http_hosts = BoundedDict(int)
        self.dns_queries = BoundedDict(int)
        self.timeline = defaultdict(int)                 # second -> bytes
        self.pairs = BoundedDict(int)                     # (src,dst) -> bytes
        self.ext_out = BoundedDict(int)                   # private src -> bytes to public
        self.ext_out_flagged = set()
        self.dns_bytes = BoundedDict(int)                 # src -> bytes in DNS queries
        self.scan_ports = BoundedDict(set)                # src -> {(dst,dport)}
        self.syn_count = BoundedDict(int)                 # (src, dst, dport) -> SYNs
        self.syn_per_sec = BoundedDict(int)               # (src, second) -> SYNs
        self.arp_map = BoundedDict(str)
        self.errors = 0
        self.alerts = []
        self.alert_keys = set()
        self.samples = []                                 # printed HTTP/DNS details

    # ----- alerts -----
    def alert(self, kind, key, msg):
        if (kind, key) in self.alert_keys or len(self.alerts) >= 1000:
            return
        self.alert_keys.add((kind, key))
        msg = sanitize(msg, 300)
        line = f"[ALERT:{kind}] {msg}"
        self.alerts.append((time.time() - self.start, kind, msg))
        print(line, flush=True)

    # ----- packet handling -----
    def handle(self, pkt, ts=None):
        size = len(pkt)
        now = ts if ts is not None else time.time()
        sec = int(now - (self.t0 if ts is not None else self.start))
        sec = min(max(sec, 0), MAX_TIMELINE_SECS)
        with self.lock:
            self.total_pkts += 1
            self.total_bytes += size
            self.timeline[sec] += size
            try:
                self._parse(pkt, size, sec)
            except Exception:  # malformed/hostile packet must never kill the capture
                self.errors += 1

    def _parse(self, pkt, size, sec):
        if pkt.haslayer(ARP):
            self._arp(pkt[ARP])
            self._count("ARP", size)
            return
        if pkt.haslayer(IP):
            ip = pkt[IP]
            src, dst = ip.src, ip.dst
        elif pkt.haslayer(IPv6):
            ip = pkt[IPv6]
            src, dst = ip.src, ip.dst
        else:
            self._count("Other", size)
            return

        sport = dport = None
        name = "IP"
        if pkt.haslayer(TCP):
            l4 = pkt[TCP]
            name, sport, dport = "TCP", l4.sport, l4.dport
        elif pkt.haslayer(UDP):
            l4 = pkt[UDP]
            name, sport, dport = "UDP", l4.sport, l4.dport
        elif pkt.haslayer(ICMP):
            name = "ICMP"

        app = None
        if pkt.haslayer(DNS):
            name, app = "DNS", "DNS"
            self._dns(pkt, src, size)
        elif name == "TCP" and pkt.haslayer(Raw):
            if self._http(pkt, src, dst, size):
                name = "HTTP"

        self._count(name, size)
        self.src_bytes[src] += size
        self.src_pkts[src] += 1
        self.dst_bytes[dst] += size
        self.pairs[(src, dst)] += size
        self.service[app or service_for(name, sport, dport)] += size

        if is_private(src) and not is_private(dst):
            self.ext_out[src] += size
            if (self.ext_out[src] > self.args.exfil_bytes
                    and src not in self.ext_out_flagged):
                self.ext_out_flagged.add(src)
                self.alert("EXFIL", src,
                           f"{src} sent {self.ext_out[src]/1e6:.2f} MB to external hosts "
                           f"(threshold {self.args.exfil_bytes/1e6:.2f} MB), last dst {dst}")

        if name in ("TCP", "HTTP") or pkt.haslayer(TCP):
            self._tcp_intrusion(pkt[TCP], src, dst, sec)

    def _count(self, name, size):
        self.proto[name][0] += 1
        self.proto[name][1] += size

    def _arp(self, arp):
        if arp.op == 2:  # is-at
            old = self.arp_map.get(arp.psrc)
            if old and old != arp.hwsrc:
                self.alert("INTRUSION", f"arp{arp.psrc}{arp.hwsrc}",
                           f"Possible ARP spoofing: {arp.psrc} changed MAC {old} -> {arp.hwsrc}")
            self.arp_map[arp.psrc] = arp.hwsrc

    def _dns(self, pkt, src, size):
        dns = pkt[DNS]
        if dns.qr == 0 and pkt.haslayer(DNSQR):
            q = sanitize(pkt[DNSQR].qname, 255).rstrip(".")
            self.dns_queries[q] += 1
            self.dns_bytes[src] += size
            if len(self.samples) < 200:
                self.samples.append(f"DNS   {src} -> {q}")
            labels = q.split(".")
            if len(q) > 60 or max(len(x) for x in labels) > 40:
                self.alert("EXFIL", f"dnslong{src}",
                           f"{src} made unusually long DNS query ({len(q)} chars), "
                           f"possible DNS tunneling: {q[:70]}...")
            if self.dns_bytes[src] > self.args.exfil_bytes // 10:
                self.alert("EXFIL", f"dnsvol{src}",
                           f"{src} sent {self.dns_bytes[src]/1e3:.0f} KB of DNS queries")

    def _http(self, pkt, src, dst, size):
        data = bytes(pkt[Raw].load)[:MAX_PAYLOAD_INSPECT]
        is_req = data.startswith(HTTP_METHODS)
        is_resp = data.startswith(b"HTTP/1.")
        if not (is_req or is_resp):
            if CRED_RE.search(data[:2048]) and pkt[TCP].dport in (21, 23, 25, 80, 110, 143, 8080):
                self.alert("INTRUSION", f"cred{src}{dst}",
                           f"Cleartext credentials seen {src} -> {dst}:{pkt[TCP].dport}")
            return False
        head = data.split(b"\r\n\r\n", 1)[0].decode("latin-1", "replace")
        lines = head.split("\r\n")
        headers = {}
        for ln in lines[1:]:
            if ":" in ln:
                k, v = ln.split(":", 1)
                headers[k.strip().lower()] = v.strip()
        if is_req:
            host = sanitize(headers.get("host", dst), 100)
            self.http_hosts[host] += size
            ua = headers.get("user-agent")
            if ua:
                self.user_agents[sanitize(ua, 60)] += size
            if len(self.samples) < 200:
                self.samples.append(f"HTTP  {src} -> {host}: "
                                    f"{sanitize(redact_request_line(lines[0]))}")
        elif len(self.samples) < 200:
            self.samples.append(f"HTTP  {src} <- {dst}: {sanitize(lines[0])}")
        if CRED_RE.search(data[:2048]) or "authorization" in headers:
            self.alert("INTRUSION", f"cred{src}{dst}",
                       f"Cleartext credentials in HTTP {src} -> {dst}")
        return True

    def _tcp_intrusion(self, tcp, src, dst, sec):
        flags = int(tcp.flags)
        syn_only = (flags & 0x12) == 0x02
        null_or_xmas = flags == 0 or (flags & 0x29) == 0x29
        if null_or_xmas:
            self.alert("INTRUSION", f"stealth{src}",
                       f"Stealth scan packet (flags={flags:#04x}) from {src} to {dst}:{tcp.dport}")
        if syn_only:
            if len(self.scan_ports[src]) < MAX_TRACKED_KEYS:
                self.scan_ports[src].add((dst, tcp.dport))
            n = len(self.scan_ports[src])
            if n >= self.args.scan_ports:
                self.alert("INTRUSION", f"scan{src}",
                           f"Port scan: {src} probed {n} distinct host:port targets")
            self.syn_per_sec[(src, sec)] += 1
            if self.syn_per_sec[(src, sec)] >= self.args.syn_flood:
                self.alert("INTRUSION", f"flood{src}",
                           f"Possible SYN flood from {src}: "
                           f"{self.syn_per_sec[(src, sec)]} SYNs in 1s")
            if tcp.dport in SENSITIVE_PORTS:
                key = (src, dst, tcp.dport)
                self.syn_count[key] += 1
                if self.syn_count[key] >= self.args.brute_force:
                    self.alert("INTRUSION", f"brute{key}",
                               f"Possible brute force: {src} -> {dst}:{tcp.dport} "
                               f"({SERVICES.get(tcp.dport)}) {self.syn_count[key]} connection attempts")

    # ----- spike detection -----
    def check_spikes(self, upto=None):
        with self.lock:
            secs = sorted(k for k in self.timeline if upto is None or k < upto)
            series = [self.timeline[s] for s in secs]
        for i, s in enumerate(secs):
            hist = series[max(0, i - 15):i]
            if len(hist) < 5:
                continue
            mean = statistics.fmean(hist)
            sd = statistics.pstdev(hist)
            thresh = mean + self.args.spike_sigma * max(sd, mean * 0.25)
            if series[i] > thresh and series[i] > self.args.spike_min:
                self.alert("SPIKE", s,
                           f"Traffic spike at t={s}s: {series[i]/1e3:.1f} KB/s "
                           f"(baseline {mean/1e3:.1f} KB/s)")

    # ----- reporting -----
    def summary(self, final=False):
        with self.lock:
            el = max(time.time() - self.start, 1e-9) if not final else self.elapsed
            lines = [f"\n=== {'FINAL ' if final else 'Running '}summary @ {el:.0f}s: "
                     f"{self.total_pkts} pkts, {self.total_bytes/1e3:.1f} KB, "
                     f"{self.total_bytes*8/el/1e3:.1f} kbit/s ==="]
            dropped = sum(d.dropped for d in vars(self).values() if isinstance(d, BoundedDict))
            if dropped or self.errors:
                lines.append(f"(limits hit: {dropped} untracked keys, "
                             f"{self.errors} unparseable packets)")
            lines.append("Protocol            Packets        Bytes")
            for n, (p, b) in sorted(self.proto.items(), key=lambda x: -x[1][1]):
                lines.append(f"  {n:<14}{p:>10}{b:>13}")
            lines.append(f"Top talkers (source IP) [top {self.args.top}]:")
            for ip, b in sorted(self.src_bytes.items(), key=lambda x: -x[1])[:self.args.top]:
                share = 100 * b / max(self.total_bytes, 1)
                lines.append(f"  {ip:<40}{self.src_pkts[ip]:>8} pkts{b:>11} B {share:5.1f}%")
            lines.append("Top applications/services by bytes:")
            for s, b in sorted(self.service.items(), key=lambda x: -x[1])[:5]:
                lines.append(f"  {s:<20}{b:>11} B")
            if final:
                for title, d in (("HTTP hosts", self.http_hosts),
                                 ("HTTP user agents (clients)", self.user_agents),
                                 ("DNS queries", self.dns_queries)):
                    if d:
                        lines.append(f"{title}:")
                        for k, v in sorted(d.items(), key=lambda x: -x[1])[:5]:
                            lines.append(f"  {k[:60]:<60}{v:>9}")
                if self.samples:
                    lines.append("Sample parsed HTTP/DNS traffic:")
                    lines += [f"  {s}" for s in self.samples[:10]]
        print("\n".join(lines), flush=True)

    def plot(self, path):
        with self.lock:
            tl = dict(self.timeline)
            proto = dict(self.proto)
            talkers = sorted(self.src_bytes.items(), key=lambda x: -x[1])[: self.args.top]
            services = sorted(self.service.items(), key=lambda x: -x[1])[: self.args.top]
            spikes = [a[2] for a in self.alerts if a[1] == "SPIKE"]
            n_alerts = len(self.alerts)
        fig, ax = plt.subplots(2, 2, figsize=(14, 9))
        fig.suptitle(f"Network traffic analysis ({self.total_pkts} packets, "
                     f"{self.total_bytes/1e3:.1f} KB, {n_alerts} alerts)")
        n = min(int(self.elapsed), MAX_TIMELINE_SECS) + 1
        xs = list(range(n))
        ys = [tl.get(x, 0) / 1e3 for x in xs]
        ax[0, 0].plot(xs, ys, color="tab:blue")
        for m in spikes:
            t = int(re.search(r"t=(\d+)s", m).group(1))
            if t < n:
                ax[0, 0].axvline(t, color="red", alpha=0.4)
        ax[0, 0].set(title="Bandwidth over time (red = spike)", xlabel="seconds", ylabel="KB/s")
        if talkers:
            ax[0, 1].barh([t[0] for t in talkers][::-1], [t[1] / 1e3 for t in talkers][::-1],
                          color="tab:orange")
        ax[0, 1].set(title="Top talkers (source IP)", xlabel="KB")
        if proto:
            names = sorted(proto, key=lambda k: -proto[k][1])
            ax[1, 0].bar(names, [proto[k][1] / 1e3 for k in names], color="tab:green")
            ax[1, 0].set(title="Bytes per protocol", ylabel="KB")
            ax[1, 0].tick_params(axis="x", rotation=30)
        if services:
            ax[1, 1].barh([s[0] for s in services][::-1], [s[1] / 1e3 for s in services][::-1],
                          color="tab:purple")
        ax[1, 1].set(title="Top applications / services", xlabel="KB")
        fig.tight_layout()
        buf = io.BytesIO()
        fig.savefig(buf, format=IMAGE_EXTS[os.path.splitext(path)[1].lower()], dpi=110)
        plt.close(fig)
        write_private_file(path, buf.getvalue())


def write_private_file(path, data, append=False):
    """Write with owner-only permissions, refusing to follow symlinks."""
    flags = os.O_WRONLY | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
    flags |= os.O_APPEND if append else os.O_TRUNC
    fd = os.open(path, flags, 0o600)
    with os.fdopen(fd, "ab" if append else "wb") as f:
        f.write(data)


def validate_output_path(path):
    ext = os.path.splitext(path)[1].lower()
    if ext not in IMAGE_EXTS:
        raise ValueError(f"output must end in one of {sorted(IMAGE_EXTS)}")
    if os.path.islink(path):
        raise ValueError("refusing to write through a symlink")
    if os.path.exists(path) and not os.path.isfile(path):
        raise ValueError("output path exists and is not a regular file")
    if not os.path.isdir(os.path.dirname(os.path.abspath(path))):
        raise ValueError("output directory does not exist")
    return path


def validate_filter(expr):
    if expr is None:
        return None
    if len(expr) > MAX_FILTER_LEN or not FILTER_RE.match(expr):
        raise ValueError("BPF filter too long or contains unsupported characters")
    return expr


def validate_interface(name):
    if name is not None and name not in get_if_list():
        raise ValueError(f"unknown interface {sanitize(name, 40)!r}; "
                         f"available: {', '.join(get_if_list())}")
    return name


def validate_pcap(path):
    if not os.path.isfile(path):
        raise ValueError("pcap path is not a regular file")
    if os.path.getsize(path) > MAX_PCAP_BYTES:
        raise ValueError(f"pcap larger than {MAX_PCAP_BYTES // 2**20} MB limit")
    return path


def audit(args, mode):
    """Append a record of every run (who/what/when) to an owner-only log."""
    try:
        rec = (f"{datetime.now(timezone.utc).isoformat()} user={getpass.getuser()} "
               f"uid={os.getuid()} mode={mode} iface={sanitize(args.interface or 'default', 40)} "
               f"filter={sanitize(args.filter or '-', 100)} duration={args.duration}\n")
        write_private_file(args.audit_log, rec.encode(), append=True)
    except OSError as e:
        print(f"warning: could not write audit log: {e}", file=sys.stderr)


def confirm_authorization(args):
    """Live capture only proceeds with explicit acknowledgement that the operator
    is permitted to monitor this network."""
    if args.authorized:
        return True
    if sys.stdin.isatty():
        ans = input("Capturing traffic may be illegal without authorization.\n"
                    "Do you have permission to monitor this network? [y/N] ")
        return ans.strip().lower() in ("y", "yes")
    return False


def drop_privileges():
    """After the raw socket is open, give up root (when started via sudo) so the
    parsing code and output files run unprivileged."""
    if os.name != "posix" or os.geteuid() != 0:
        return
    uid, gid = os.environ.get("SUDO_UID"), os.environ.get("SUDO_GID")
    if not uid or not gid or int(uid) == 0:
        print("note: running as root; prefer `setcap cap_net_raw,cap_net_admin+eip` "
              "on the interpreter instead.", file=sys.stderr)
        return
    os.setgroups([])
    os.setgid(int(gid))
    os.setuid(int(uid))
    try:
        os.setuid(0)
    except PermissionError:
        print(f"dropped privileges to uid {uid}", file=sys.stderr)
    else:
        raise RuntimeError("failed to permanently drop root privileges")


def bounded(lo, hi, cast):
    def conv(v):
        x = cast(v)
        if not lo <= x <= hi:
            raise argparse.ArgumentTypeError(f"must be between {lo} and {hi}")
        return x
    return conv


def parse_args():
    p = argparse.ArgumentParser(description="Network traffic analyzer and visualizer (scapy)")
    p.add_argument("-i", "--interface", help="interface to capture on (default: scapy default)")
    p.add_argument("-d", "--duration", type=bounded(0.1, MAX_DURATION, float), default=30,
                   help=f"capture seconds, max {MAX_DURATION} (default 30)")
    p.add_argument("-f", "--filter", default=None, help="BPF filter, e.g. 'tcp port 80'")
    p.add_argument("-r", "--pcap", help="analyze a pcap file instead of live capture")
    p.add_argument("-o", "--output", default="traffic_report.png",
                   help="output image path (.png/.jpg)")
    p.add_argument("--interval", type=bounded(1, 3600, float), default=5,
                   help="running summary interval (s)")
    p.add_argument("--top", type=bounded(1, 50, int), default=5, help="number of top entries")
    p.add_argument("--list-interfaces", action="store_true")
    s = p.add_argument_group("security")
    s.add_argument("--authorized", action="store_true",
                   help="confirm you are authorized to monitor this network (required for "
                        "live capture when not run interactively)")
    s.add_argument("--promisc", action="store_true",
                   help="enable promiscuous mode (off by default: only traffic to/from this host)")
    s.add_argument("--audit-log", default="traffic_audit.log",
                   help="append-only run log (owner-only permissions)")
    g = p.add_argument_group("detection thresholds")
    g.add_argument("--spike-sigma", type=bounded(0.5, 100, float), default=3.0)
    g.add_argument("--spike-min", type=bounded(1, 10**12, int), default=50_000,
                   help="min bytes/s to call a spike")
    g.add_argument("--exfil-bytes", type=bounded(1, 10**12, int), default=5_000_000,
                   help="bytes sent by one internal host to external IPs before alert")
    g.add_argument("--scan-ports", type=bounded(2, 65535, int), default=15,
                   help="distinct SYN targets = port scan")
    g.add_argument("--syn-flood", type=bounded(2, 10**7, int), default=100,
                   help="SYNs/sec from one source")
    g.add_argument("--brute-force", type=bounded(2, 10**6, int), default=10,
                   help="SYNs to one sensitive port (SSH/RDP/...) from one source")
    a = p.parse_args()
    try:
        validate_filter(a.filter)
        validate_output_path(a.output)
        if a.pcap:
            validate_pcap(a.pcap)
    except ValueError as e:
        p.error(str(e))
    return a


def main():
    args = parse_args()
    if args.list_interfaces:
        print("\n".join(get_if_list()))
        return 0
    an = Analyzer(args)

    if args.pcap:
        audit(args, "pcap")
        try:
            with PcapReader(args.pcap) as reader:
                first = None
                last = 0.0
                for n, p in enumerate(reader):
                    if n >= MAX_PCAP_PACKETS:
                        print(f"warning: stopped after {MAX_PCAP_PACKETS} packets",
                              file=sys.stderr)
                        break
                    t = float(p.time)
                    if first is None:
                        first = t
                        an.t0 = t
                    an.handle(p, t)
                    last = t
        except Exception as e:  # corrupt/hostile capture files
            if not an.total_pkts:
                print(f"Cannot read pcap: {sanitize(e, 200)}", file=sys.stderr)
                return 1
            print(f"warning: pcap parse stopped early: {sanitize(e, 200)}", file=sys.stderr)
        if not an.total_pkts:
            print("Empty pcap.")
            return 1
        an.elapsed = max(last - an.t0, 0.0)
    else:
        try:
            validate_interface(args.interface)
        except ValueError as e:
            print(f"error: {e}", file=sys.stderr)
            return 2
        if not confirm_authorization(args):
            print("error: live capture requires confirmation that you are authorized to "
                  "monitor this network (pass --authorized).", file=sys.stderr)
            return 2
        conf.sniff_promisc = args.promisc
        audit(args, "live")
        iface = args.interface or conf.iface
        print(f"Capturing on {iface} for {args.duration:.0f}s"
              f"{' filter=' + args.filter if args.filter else ''} ...", flush=True)
        started = threading.Event()
        try:
            sniffer = AsyncSniffer(iface=args.interface, filter=args.filter, store=False,
                                   prn=an.handle, started_callback=started.set)
            sniffer.start()
            if not started.wait(5):
                raise PermissionError("sniffer failed to start")
            drop_privileges()
        except (PermissionError, OSError) as e:
            print(f"Cannot capture on {iface}: {e}\nTry running with sudo, or check "
                  f"--list-interfaces.", file=sys.stderr)
            return 1
        an.start = time.time()
        end = an.start + args.duration
        next_print = an.start + args.interval
        try:
            while time.time() < end:
                time.sleep(0.25)
                if time.time() >= next_print:
                    an.check_spikes(upto=int(time.time() - an.start))
                    an.summary()
                    next_print += args.interval
        except KeyboardInterrupt:
            print("\nInterrupted, finishing up.")
        try:
            sniffer.stop()
        except Exception:
            pass
        an.elapsed = time.time() - an.start

    an.check_spikes()
    an.summary(final=True)
    print(f"\nAlerts: {len(an.alerts)}")
    for t, kind, msg in an.alerts:
        print(f"  t={t:6.1f}s {kind:<9} {msg}")
    an.plot(args.output)
    print(f"Dashboard saved to {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
