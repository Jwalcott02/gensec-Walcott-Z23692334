"""Unit tests for app.py using synthetic packets (no network capture needed)."""
import contextlib
import io
import unittest
from types import SimpleNamespace
from unittest import mock

from scapy.all import ARP, DNS, DNSQR, ICMP, IP, TCP, UDP, Ether, Raw

import app


def make_args(**overrides):
    defaults = dict(
        interface=None, duration=30, filter=None, pcap=None, output="x.png",
        interval=5, top=5, spike_sigma=3.0, spike_min=50_000,
        exfil_bytes=5_000, scan_ports=15, syn_flood=100, brute_force=10,
    )
    defaults.update(overrides)
    return SimpleNamespace(**defaults)


class AnalyzerTestCase(unittest.TestCase):
    def setUp(self):
        self.an = app.Analyzer(make_args())
        self.an.t0 = 0.0
        self.an.elapsed = 60

    def feed(self, pkt, ts=0.0):
        with contextlib.redirect_stdout(io.StringIO()):
            self.an.handle(pkt, ts)

    def kinds(self):
        return [a[1] for a in self.an.alerts]

    def alerts_text(self, kind):
        return [a[2] for a in self.an.alerts if a[1] == kind]


class HelperTests(unittest.TestCase):
    def test_is_private(self):
        self.assertTrue(app.is_private("10.1.2.3"))
        self.assertTrue(app.is_private("192.168.0.1"))
        self.assertTrue(app.is_private("127.0.0.1"))
        self.assertFalse(app.is_private("8.8.8.8"))

    def test_is_private_invalid_defaults_true(self):
        self.assertTrue(app.is_private("not-an-ip"))

    def test_service_for(self):
        self.assertEqual(app.service_for("TCP", 50000, 443), "HTTPS")
        self.assertEqual(app.service_for("TCP", 22, 50000), "SSH")
        self.assertEqual(app.service_for("TCP", 40000, 41000), "TCP/40000")
        self.assertEqual(app.service_for("ICMP", None, None), "ICMP")


class ParsingTests(AnalyzerTestCase):
    def test_tcp_counted(self):
        pkt = Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=1234, dport=443, flags="A")
        self.feed(pkt)
        self.assertEqual(self.an.total_pkts, 1)
        self.assertEqual(self.an.proto["TCP"], [1, len(pkt)])
        self.assertEqual(self.an.src_bytes["10.0.0.1"], len(pkt))
        self.assertEqual(self.an.dst_bytes["10.0.0.2"], len(pkt))
        self.assertEqual(self.an.service["HTTPS"], len(pkt))

    def test_udp_and_icmp(self):
        udp = Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / UDP(sport=5000, dport=123)
        icmp = Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / ICMP()
        self.feed(udp)
        self.feed(icmp)
        self.assertEqual(self.an.proto["UDP"][0], 1)
        self.assertEqual(self.an.proto["ICMP"][0], 1)
        self.assertEqual(self.an.service["NTP"], len(udp))
        self.assertEqual(self.an.src_pkts["10.0.0.1"], 2)

    def test_non_ip_is_other(self):
        self.feed(Ether(type=0x1234) / Raw(b"abc"))
        self.assertEqual(self.an.proto["Other"][0], 1)
        self.assertEqual(self.an.src_bytes, {})

    def test_dns_query_parsed(self):
        pkt = (Ether() / IP(src="10.0.0.1", dst="8.8.8.8") / UDP(sport=5555, dport=53)
               / DNS(rd=1, qd=DNSQR(qname="example.com")))
        self.feed(pkt)
        self.assertEqual(self.an.proto["DNS"][0], 1)
        self.assertEqual(self.an.dns_queries["example.com"], 1)
        self.assertEqual(self.an.service["DNS"], len(pkt))

    def test_http_request_parsed(self):
        payload = (b"GET /index.html HTTP/1.1\r\nHost: example.org\r\n"
                   b"User-Agent: unit-test/1.0\r\n\r\n")
        pkt = (Ether() / IP(src="10.0.0.1", dst="93.184.216.34")
               / TCP(sport=40000, dport=80, flags="PA") / Raw(payload))
        self.feed(pkt)
        self.assertEqual(self.an.proto["HTTP"][0], 1)
        self.assertIn("example.org", self.an.http_hosts)
        self.assertIn("unit-test/1.0", self.an.user_agents)
        self.assertTrue(any("GET /index.html" in s for s in self.an.samples))
        self.assertEqual(self.kinds(), [])

    def test_http_response_parsed(self):
        pkt = (Ether() / IP(src="93.184.216.34", dst="10.0.0.1")
               / TCP(sport=80, dport=40000, flags="PA")
               / Raw(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"))
        self.feed(pkt)
        self.assertEqual(self.an.proto["HTTP"][0], 1)
        self.assertTrue(any("200 OK" in s for s in self.an.samples))

    def test_non_http_payload_stays_tcp(self):
        pkt = (Ether() / IP(src="10.0.0.1", dst="10.0.0.2")
               / TCP(sport=40000, dport=9000, flags="PA") / Raw(b"\x00\x01binary"))
        self.feed(pkt)
        self.assertEqual(self.an.proto["TCP"][0], 1)
        self.assertNotIn("HTTP", self.an.proto)

    def test_pair_and_timeline_tracking(self):
        pkt = Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / UDP(sport=1, dport=2)
        self.feed(pkt, ts=3.2)
        self.assertEqual(self.an.timeline[3], len(pkt))
        self.assertEqual(self.an.pairs[("10.0.0.1", "10.0.0.2")], len(pkt))


class AnomalyTests(AnalyzerTestCase):
    def test_port_scan_detected(self):
        for port in range(1, 20):
            self.feed(Ether() / IP(src="6.6.6.6", dst="10.0.0.5")
                      / TCP(sport=999, dport=port, flags="S"))
        self.assertTrue(any("Port scan: 6.6.6.6" in m for m in self.alerts_text("INTRUSION")))

    def test_few_syns_not_a_scan(self):
        for port in range(1, 5):
            self.feed(Ether() / IP(src="10.0.0.9", dst="10.0.0.5")
                      / TCP(sport=999, dport=port, flags="S"))
        self.assertEqual(self.kinds(), [])

    def test_syn_flood_detected(self):
        an = app.Analyzer(make_args(syn_flood=20, scan_ports=10_000))
        an.t0 = 0.0
        with contextlib.redirect_stdout(io.StringIO()):
            for i in range(25):
                an.handle(Ether() / IP(src="7.7.7.7", dst="10.0.0.5")
                          / TCP(sport=1000 + i, dport=80, flags="S"), 1.0)
        self.assertTrue(any("SYN flood" in a[2] for a in an.alerts))

    def test_ssh_brute_force_detected(self):
        for i in range(12):
            self.feed(Ether() / IP(src="6.6.6.6", dst="10.0.0.5")
                      / TCP(sport=2000 + i, dport=22, flags="S"))
        self.assertTrue(any("brute force" in m for m in self.alerts_text("INTRUSION")))

    def test_null_scan_flagged(self):
        self.feed(Ether() / IP(src="6.6.6.6", dst="10.0.0.5") / TCP(dport=80, flags=0))
        self.assertTrue(any("Stealth scan" in m for m in self.alerts_text("INTRUSION")))

    def test_xmas_scan_flagged(self):
        self.feed(Ether() / IP(src="6.6.6.6", dst="10.0.0.5") / TCP(dport=80, flags="FPU"))
        self.assertTrue(any("Stealth scan" in m for m in self.alerts_text("INTRUSION")))

    def test_cleartext_credentials_in_http(self):
        payload = (b"POST /login HTTP/1.1\r\nHost: x.test\r\n\r\n"
                   b"user=a&password=secret")
        self.feed(Ether() / IP(src="10.0.0.1", dst="1.2.3.4")
                  / TCP(dport=80, flags="PA") / Raw(payload))
        self.assertTrue(any("credentials" in m for m in self.alerts_text("INTRUSION")))

    def test_cleartext_credentials_non_http_ftp(self):
        self.feed(Ether() / IP(src="10.0.0.1", dst="10.0.0.2")
                  / TCP(dport=21, flags="PA") / Raw(b"PASS password=hunter2"))
        self.assertTrue(any("credentials" in m for m in self.alerts_text("INTRUSION")))

    def test_arp_spoofing_detected(self):
        self.feed(Ether() / ARP(op=2, psrc="10.0.0.1", hwsrc="aa:aa:aa:aa:aa:aa"))
        self.assertEqual(self.kinds(), [])
        self.feed(Ether() / ARP(op=2, psrc="10.0.0.1", hwsrc="bb:bb:bb:bb:bb:bb"))
        self.assertTrue(any("ARP spoofing" in m for m in self.alerts_text("INTRUSION")))
        self.assertEqual(self.an.proto["ARP"][0], 2)

    def test_arp_stable_mac_no_alert(self):
        for _ in range(3):
            self.feed(Ether() / ARP(op=2, psrc="10.0.0.1", hwsrc="aa:aa:aa:aa:aa:aa"))
        self.assertEqual(self.kinds(), [])

    def test_exfiltration_volume_to_external(self):
        for _ in range(8):
            self.feed(Ether() / IP(src="10.0.0.5", dst="1.2.3.4")
                      / TCP(dport=443, flags="PA") / Raw(b"x" * 1000))
        exfil = self.alerts_text("EXFIL")
        self.assertEqual(len(exfil), 1)  # deduplicated
        self.assertIn("10.0.0.5", exfil[0])

    def test_internal_traffic_not_exfil(self):
        for _ in range(20):
            self.feed(Ether() / IP(src="10.0.0.5", dst="10.0.0.6")
                      / TCP(dport=443, flags="PA") / Raw(b"x" * 1000))
        self.assertEqual(self.alerts_text("EXFIL"), [])

    def test_inbound_traffic_not_exfil(self):
        for _ in range(20):
            self.feed(Ether() / IP(src="1.2.3.4", dst="10.0.0.5")
                      / TCP(sport=443, dport=5000, flags="PA") / Raw(b"x" * 1000))
        self.assertEqual(self.alerts_text("EXFIL"), [])

    def test_dns_tunneling_long_query(self):
        name = "a" * 50 + ".evil.com"
        self.feed(Ether() / IP(src="10.0.0.5", dst="8.8.8.8") / UDP(dport=53)
                  / DNS(rd=1, qd=DNSQR(qname=name)))
        self.assertTrue(any("DNS tunneling" in m for m in self.alerts_text("EXFIL")))

    def test_normal_dns_no_alert(self):
        self.feed(Ether() / IP(src="10.0.0.5", dst="8.8.8.8") / UDP(dport=53)
                  / DNS(rd=1, qd=DNSQR(qname="example.com")))
        self.assertEqual(self.kinds(), [])

    def test_dns_volume_alert(self):
        an = app.Analyzer(make_args(exfil_bytes=1000))  # DNS threshold = 100 B
        an.t0 = 0.0
        with contextlib.redirect_stdout(io.StringIO()):
            for i in range(5):
                an.handle(Ether() / IP(src="10.0.0.5", dst="8.8.8.8") / UDP(dport=53)
                          / DNS(rd=1, qd=DNSQR(qname=f"h{i}.example.com")), 0.0)
        self.assertTrue(any("KB of DNS queries" in a[2] for a in an.alerts))

    def test_alert_deduplication(self):
        with contextlib.redirect_stdout(io.StringIO()):
            self.an.alert("X", "k", "first")
            self.an.alert("X", "k", "second")
        self.assertEqual(len(self.an.alerts), 1)


class SpikeTests(AnalyzerTestCase):
    def test_spike_detected(self):
        for s in range(10):
            self.an.timeline[s] = 1_000
        self.an.timeline[10] = 500_000
        with contextlib.redirect_stdout(io.StringIO()):
            self.an.check_spikes()
        self.assertEqual(self.kinds(), ["SPIKE"])
        self.assertIn("t=10s", self.alerts_text("SPIKE")[0])

    def test_steady_traffic_no_spike(self):
        for s in range(30):
            self.an.timeline[s] = 100_000
        with contextlib.redirect_stdout(io.StringIO()):
            self.an.check_spikes()
        self.assertEqual(self.kinds(), [])

    def test_small_burst_below_minimum_ignored(self):
        for s in range(10):
            self.an.timeline[s] = 100
        self.an.timeline[10] = 10_000  # big relative jump, but < spike_min
        with contextlib.redirect_stdout(io.StringIO()):
            self.an.check_spikes()
        self.assertEqual(self.kinds(), [])

    def test_not_enough_history(self):
        self.an.timeline[0] = 1_000
        self.an.timeline[1] = 900_000
        with contextlib.redirect_stdout(io.StringIO()):
            self.an.check_spikes()
        self.assertEqual(self.kinds(), [])

    def test_upto_excludes_incomplete_second(self):
        for s in range(10):
            self.an.timeline[s] = 1_000
        self.an.timeline[10] = 500_000
        with contextlib.redirect_stdout(io.StringIO()):
            self.an.check_spikes(upto=10)
        self.assertEqual(self.kinds(), [])


class ReportTests(AnalyzerTestCase):
    def test_summary_lists_top_talkers_and_protocols(self):
        self.feed(Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / TCP(dport=443, flags="A")
                  / Raw(b"x" * 500))
        self.feed(Ether() / IP(src="10.0.0.3", dst="10.0.0.2") / UDP(dport=9999))
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.an.summary(final=True)
        out = buf.getvalue()
        self.assertIn("TCP", out)
        self.assertIn("UDP", out)
        self.assertLess(out.index("10.0.0.1"), out.index("10.0.0.3"))  # sorted by bytes

    def test_plot_writes_file(self):
        import os
        import tempfile
        self.feed(Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / TCP(dport=80, flags="A"), 1.0)
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "out.png")
            self.an.plot(path)
            self.assertGreater(os.path.getsize(path), 0)


class MainTests(unittest.TestCase):
    def test_default_arguments(self):
        with mock.patch("sys.argv", ["app.py"]):
            a = app.parse_args()
        self.assertEqual(a.duration, 30)
        self.assertIsNone(a.interface)

    def test_interface_and_duration_arguments(self):
        with mock.patch("sys.argv", ["app.py", "--interface", "eth9", "--duration", "5"]):
            a = app.parse_args()
        self.assertEqual(a.interface, "eth9")
        self.assertEqual(a.duration, 5)

    def test_invalid_duration_rejected(self):
        with mock.patch("sys.argv", ["app.py", "-d", "0"]), \
                contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                app.parse_args()

    def test_main_pcap_mode_with_mocked_reader(self):
        pkts = []
        for i in range(3):
            p = Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / TCP(dport=80, flags="A")
            p.time = 100.0 + i
            pkts.append(p)
        reader = mock.MagicMock()
        reader.__enter__.return_value = iter(pkts)
        with mock.patch("sys.argv", ["app.py", "-r", "fake.pcap", "-o", "/tmp/opencode/t.png"]), \
                mock.patch.object(app, "validate_pcap"), \
                mock.patch.object(app, "audit"), \
                mock.patch.object(app, "PcapReader", return_value=reader), \
                mock.patch.object(app.Analyzer, "plot") as plot, \
                contextlib.redirect_stdout(io.StringIO()) as out:
            rc = app.main()
        self.assertEqual(rc, 0)
        plot.assert_called_once()
        self.assertIn("3 pkts", out.getvalue())


class SecurityTests(AnalyzerTestCase):
    def test_sanitize_strips_control_chars(self):
        out = app.sanitize("evil\x1b[31m\r\nname\x00")
        self.assertNotRegex(out, r"[\x00-\x1f\x7f]")
        self.assertEqual(app.sanitize(b"a\x07b"), "a?b")
        self.assertEqual(len(app.sanitize("a" * 500, 50)), 50)

    def test_redact_query_string(self):
        self.assertEqual(app.redact_request_line("GET /a?token=s3cret HTTP/1.1"),
                         "GET /a?[redacted] HTTP/1.1")

    def test_http_sample_redacts_query_and_sanitizes_host(self):
        payload = (b"GET /x?password=hunter2 HTTP/1.1\r\nHost: ev\x1b[1mil.com\r\n"
                   b"User-Agent: ua\x1b[0m\r\n\r\n")
        self.feed(Ether() / IP(src="10.0.0.1", dst="1.2.3.4")
                  / TCP(dport=80, flags="PA") / Raw(payload))
        text = " ".join(self.an.samples) + " ".join(self.an.http_hosts) + \
            " ".join(self.an.user_agents)
        self.assertNotIn("hunter2", text)
        self.assertNotIn("\x1b", text)

    def test_alert_message_sanitized(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.an.alert("X", "k", "bad\x1b[2Jmsg\nINJECTED")
        self.assertNotIn("\x1b", buf.getvalue())
        self.assertEqual(buf.getvalue().count("\n"), 1)

    def test_bounded_dict_caps_keys(self):
        d = app.BoundedDict(int, cap=3)
        for i in range(10):
            d[i] += 1
        self.assertEqual(len(d), 3)
        self.assertEqual(d.dropped, 7)

    def test_many_spoofed_sources_bounded(self):
        self.an.src_bytes.cap = 50
        for i in range(500):
            self.feed(Ether() / IP(src=f"10.1.{i // 250}.{i % 250}", dst="10.0.0.2")
                      / UDP(sport=1, dport=2))
        self.assertLessEqual(len(self.an.src_bytes), 50)
        self.assertEqual(self.an.total_pkts, 500)

    def test_timeline_buckets_capped(self):
        pkt = Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / UDP()
        self.feed(pkt, ts=10 ** 9)
        self.feed(pkt, ts=-10 ** 9)
        self.assertLessEqual(max(self.an.timeline), app.MAX_TIMELINE_SECS)
        self.assertGreaterEqual(min(self.an.timeline), 0)

    def test_malformed_packet_does_not_crash(self):
        with mock.patch.object(app.Analyzer, "_count", side_effect=RuntimeError("boom")):
            self.feed(Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / UDP())
        self.assertEqual(self.an.errors, 1)
        self.assertEqual(self.an.total_pkts, 1)

    def test_validate_filter(self):
        self.assertEqual(app.validate_filter("tcp port 80 and host 1.2.3.4"),
                         "tcp port 80 and host 1.2.3.4")
        self.assertIsNone(app.validate_filter(None))
        for bad in ("tcp; rm -rf /", "$(id)", "`id`", "a" * 300, "tcp\nudp"):
            with self.assertRaises(ValueError):
                app.validate_filter(bad)

    def test_validate_interface(self):
        with mock.patch.object(app, "get_if_list", return_value=["eth0", "lo"]):
            self.assertEqual(app.validate_interface("eth0"), "eth0")
            self.assertIsNone(app.validate_interface(None))
            with self.assertRaises(ValueError):
                app.validate_interface("eth0; reboot")

    def test_validate_output_path(self):
        import os
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            ok = os.path.join(d, "r.png")
            self.assertEqual(app.validate_output_path(ok), ok)
            with self.assertRaises(ValueError):
                app.validate_output_path(os.path.join(d, "r.sh"))
            with self.assertRaises(ValueError):
                app.validate_output_path(os.path.join(d, "missing", "r.png"))
            target = os.path.join(d, "victim")
            open(target, "w").close()
            link = os.path.join(d, "l.png")
            os.symlink(target, link)
            with self.assertRaises(ValueError):
                app.validate_output_path(link)

    def test_write_private_file_permissions_and_symlink(self):
        import os
        import stat
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "f.png")
            app.write_private_file(p, b"data")
            self.assertEqual(stat.S_IMODE(os.stat(p).st_mode), 0o600)
            target = os.path.join(d, "victim")
            open(target, "w").close()
            link = os.path.join(d, "l")
            os.symlink(target, link)
            with self.assertRaises(OSError):
                app.write_private_file(link, b"x")

    def test_validate_pcap_size_limit(self):
        import tempfile
        with tempfile.NamedTemporaryFile() as f:
            self.assertEqual(app.validate_pcap(f.name), f.name)
            with mock.patch.object(app, "MAX_PCAP_BYTES", -1):
                with self.assertRaises(ValueError):
                    app.validate_pcap(f.name)
        with self.assertRaises(ValueError):
            app.validate_pcap("/nonexistent/file.pcap")

    def test_duration_and_threshold_limits(self):
        for argv in (["-d", str(app.MAX_DURATION + 1)], ["--top", "1000"],
                     ["--scan-ports", "0"], ["-f", "tcp;id"]):
            with mock.patch("sys.argv", ["app.py"] + argv), \
                    contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit):
                    app.parse_args()

    def test_audit_log_written_private(self):
        import os
        import stat
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            log = os.path.join(d, "audit.log")
            app.audit(make_args(audit_log=log, interface="eth0", filter="tcp"), "live")
            with open(log) as f:
                self.assertIn("mode=live", f.read())
            self.assertEqual(stat.S_IMODE(os.stat(log).st_mode), 0o600)

    def test_live_capture_requires_authorization(self):
        with mock.patch("sys.argv", ["app.py"]), \
                mock.patch.object(app.sys.stdin, "isatty", return_value=False), \
                mock.patch.object(app, "AsyncSniffer") as sniffer, \
                mock.patch.object(app, "audit"), \
                contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(app.main(), 2)
        sniffer.assert_not_called()

    def test_interactive_authorization_prompt(self):
        args = make_args(authorized=False)
        with mock.patch.object(app.sys.stdin, "isatty", return_value=True):
            with mock.patch("builtins.input", return_value="y"):
                self.assertTrue(app.confirm_authorization(args))
            with mock.patch("builtins.input", return_value=""):
                self.assertFalse(app.confirm_authorization(args))
        self.assertTrue(app.confirm_authorization(make_args(authorized=True)))

    def test_unknown_interface_rejected_before_capture(self):
        with mock.patch("sys.argv", ["app.py", "-i", "bogus0", "--authorized"]), \
                mock.patch.object(app, "get_if_list", return_value=["lo"]), \
                mock.patch.object(app, "AsyncSniffer") as sniffer, \
                contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(app.main(), 2)
        sniffer.assert_not_called()

    def test_drop_privileges_noop_when_not_root(self):
        with mock.patch.object(app.os, "geteuid", return_value=1000), \
                mock.patch.object(app.os, "setuid") as setuid:
            app.drop_privileges()
        setuid.assert_not_called()

    def test_drop_privileges_from_sudo(self):
        with mock.patch.object(app.os, "geteuid", return_value=0), \
                mock.patch.dict(app.os.environ, {"SUDO_UID": "1000", "SUDO_GID": "1000"}), \
                mock.patch.object(app.os, "setgroups") as sg, \
                mock.patch.object(app.os, "setgid") as sgid, \
                mock.patch.object(app.os, "setuid",
                                  side_effect=[None, PermissionError()]) as suid, \
                contextlib.redirect_stderr(io.StringIO()):
            app.drop_privileges()
        sg.assert_called_once_with([])
        sgid.assert_called_once_with(1000)
        self.assertEqual(suid.call_count, 2)


if __name__ == "__main__":
    unittest.main()
