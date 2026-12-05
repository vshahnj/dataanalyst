import unittest

from netbottleneck import analyze, probes, report, system

LINUX_PING = """PING 192.168.1.1 (192.168.1.1) 56(84) bytes of data.
64 bytes from 192.168.1.1: icmp_seq=1 ttl=64 time=1.84 ms
64 bytes from 192.168.1.1: icmp_seq=2 ttl=64 time=2.10 ms
64 bytes from 192.168.1.1: icmp_seq=4 ttl=64 time=1.95 ms

--- 192.168.1.1 ping statistics ---
4 packets transmitted, 3 received, 25% packet loss, time 603ms
"""

MAC_PING = """PING 1.1.1.1 (1.1.1.1): 56 data bytes
64 bytes from 1.1.1.1: icmp_seq=0 ttl=57 time=12.345 ms
64 bytes from 1.1.1.1: icmp_seq=1 ttl=57 time=11.002 ms

--- 1.1.1.1 ping statistics ---
2 packets transmitted, 2 packets received, 0.0% packet loss
"""

WIN_PING = """Pinging 192.168.0.1 with 32 bytes of data:
Reply from 192.168.0.1: bytes=32 time=3ms TTL=64
Reply from 192.168.0.1: bytes=32 time<1ms TTL=64
Request timed out.

Ping statistics for 192.168.0.1:
    Packets: Sent = 3, Received = 2, Lost = 1 (33% loss),
"""

WIN_ROUTE = """===========================================================================
IPv4 Route Table
===========================================================================
Active Routes:
Network Destination        Netmask          Gateway       Interface  Metric
          0.0.0.0          0.0.0.0      192.168.0.1    192.168.0.23     35
          0.0.0.0          0.0.0.0         10.0.0.1       10.0.0.50     25
        127.0.0.0        255.0.0.0         On-link         127.0.0.1    331
"""

NETSH = """There is 1 interface on the system:

    Name                   : Wi-Fi
    State                  : connected
    SSID                   : HomeNet
    Radio type             : 802.11ac
    Channel                : 6
    Receive rate (Mbps)    : 144.4
    Transmit rate (Mbps)   : 130
    Signal                 : 52%
"""

IW_LINK = """Connected to aa:bb:cc:dd:ee:ff (on wlp2s0)
	SSID: HomeNet
	freq: 5180
	signal: -58 dBm
	rx bitrate: 866.7 MBit/s VHT-MCS 9 80MHz short GI VHT-NSS 2
	tx bitrate: 780.0 MBit/s VHT-MCS 8 80MHz short GI VHT-NSS 2
"""

MAC_PROFILER = """Wi-Fi:
      Interfaces:
        en0:
          Status: Connected
          Current Network Information:
            HomeNet:
              PHY Mode: 802.11ax
              Channel: 36 (5GHz, 80MHz)
              Signal / Noise: -71 dBm / -92 dBm
              Transmit Rate: 432
"""

TRACEROUTE = """traceroute to 1.1.1.1 (1.1.1.1), 20 hops max, 60 byte packets
 1  192.168.1.1  1.512 ms  1.401 ms  1.388 ms
 2  100.64.0.1  9.8 ms  10.1 ms  9.9 ms
 3  * * *
 4  203.0.113.5  48.2 ms  47.9 ms  49.0 ms
 5  1.1.1.1  50.1 ms  49.7 ms  50.3 ms
"""

TRACERT = """Tracing route to 1.1.1.1 over a maximum of 20 hops

  1    <1 ms    <1 ms    <1 ms  192.168.0.1
  2     8 ms     7 ms     9 ms  10.20.0.1
  3     *        *        *     Request timed out.
  4    12 ms    11 ms    12 ms  1.1.1.1

Trace complete.
"""


class ParserTests(unittest.TestCase):
    def test_linux_ping_marks_missing_seq_as_lost(self):
        samples, sent = probes.parse_ping(LINUX_PING)
        self.assertEqual(sent, 4)
        self.assertEqual(samples, [1.84, 2.10, 1.95, None])
        self.assertEqual(probes.summarize(samples)["loss_pct"], 25.0)

    def test_mac_ping(self):
        samples, sent = probes.parse_ping(MAC_PING)
        self.assertEqual((samples, sent), ([12.345, 11.002], 2))

    def test_windows_ping(self):
        samples, sent = probes.parse_ping(WIN_PING, windows=True)
        self.assertEqual(sent, 3)
        self.assertEqual(samples, [3.0, 1.0, None])

    def test_unparseable_ping(self):
        self.assertEqual(probes.parse_ping("ping: unknown host"), (None, None))

    def test_summary_jitter(self):
        s = probes.summarize([10, 20, 10, 20])
        self.assertEqual(s["jitter_ms"], 10)
        self.assertEqual(s["median_ms"], 15)

    def test_gateway_parsers(self):
        self.assertEqual(system.parse_linux_ip_route(
            "default via 192.168.1.1 dev wlp2s0 proto dhcp metric 600"), ("192.168.1.1", "wlp2s0"))
        self.assertEqual(system.parse_proc_net_route(
            "Iface\tDestination\tGateway \tFlags\neth0\t00000000\t0101A8C0\t0003\n"),
            ("192.168.1.1", "eth0"))
        self.assertEqual(system.parse_mac_route(
            "   route to: default\n    gateway: 10.0.0.1\n  interface: en0\n"), ("10.0.0.1", "en0"))
        self.assertEqual(system.parse_windows_route(WIN_ROUTE), ("10.0.0.1", "10.0.0.50"))

    def test_wifi_parsers(self):
        w = system.parse_netsh_wlan(NETSH)
        self.assertEqual(w["signal_percent"], 52)
        self.assertEqual(w["signal_dbm"], -74)
        self.assertEqual(w["tx_rate_mbps"], 130.0)
        self.assertEqual(w["channel"], 6)
        i = system.parse_iw_link(IW_LINK)
        self.assertEqual((i["signal_dbm"], i["tx_rate_mbps"], i["frequency_mhz"]), (-58, 780.0, 5180.0))
        m = system.parse_system_profiler_wifi(MAC_PROFILER)
        self.assertEqual((m["signal_dbm"], m["tx_rate_mbps"], m["channel"]), (-71, 432.0, 36))
        self.assertEqual(m["ssid"], "HomeNet")
        self.assertEqual(system.parse_mac_ifconfig_media(
            "media: autoselect (100baseTX <full-duplex>)"), 100.0)

    def test_traceroute_parsers(self):
        hops = probes.parse_traceroute(TRACEROUTE)
        self.assertEqual([h["rtt_ms"] for h in hops], [1.39, 9.8, None, 47.9, 49.7])
        self.assertEqual(hops[3]["ip"], "203.0.113.5")
        win = probes.parse_traceroute(TRACERT)
        self.assertEqual([h["rtt_ms"] for h in win], [1.0, 7.0, None, 11.0])

    def test_dns_query_packet(self):
        q = probes.build_dns_query("example.com", 0x1234)
        self.assertEqual(q[:2], b"\x12\x34")
        self.assertIn(b"\x07example\x03com\x00", q)

    def test_private_ranges(self):
        for ip in ("192.168.1.1", "10.0.0.1", "100.64.3.2", "172.16.0.1"):
            self.assertTrue(system.is_private(ip), ip)
        self.assertFalse(system.is_private("1.1.1.1"))


def lat(median, jitter=1.0, loss=0.0, method="icmp"):
    return {"median_ms": median, "jitter_ms": jitter, "loss_pct": loss, "method": method,
            "sent": 25, "received": 25}


def dns_ok(sys_ms=20):
    entry = lambda ms: {"cached": {"median_ms": 5, "loss_pct": 0, "received": 6},
                        "uncached": {"median_ms": ms, "loss_pct": 0, "received": 6}}
    d = {"System resolver": entry(sys_ms), "Cloudflare": entry(15)}
    d["Cloudflare"]["server"] = "1.1.1.1"
    return d


def healthy(**overrides):
    r = {
        "link": {"type": "ethernet", "speed_mbps": 1000.0},
        "latency": {"gateway": lat(0.5), "internet": lat(8)},
        "dns": dns_ok(),
        "download": {"mbps": 480, "bytes": 10**9, "streams": 4},
        "upload": {"mbps": 22, "bytes": 10**8, "streams": 4},
        "download_single": {"mbps": 400, "bytes": 10**8},
        "loaded_latency": {"download": lat(12), "upload": lat(15)},
        "connections": [{"host": "a", "tls_ms": 20, "ttfb_ms": 40}],
        "traceroute": [],
    }
    r.update(overrides)
    return r


class AnalysisTests(unittest.TestCase):
    def verdict(self, r, **plan):
        return analyze.analyze(r, **plan)

    def test_healthy_network(self):
        a = self.verdict(healthy(), plan_down=500, plan_up=20)
        self.assertIsNone(a["verdict"]["stage"])
        self.assertTrue(all(s["status"] in ("good", "unknown") for s in a["stages"]))

    def test_weak_wifi_is_blamed_first(self):
        r = healthy(link={"type": "wifi", "signal_dbm": -80, "tx_rate_mbps": 72, "band": "2.4 GHz"},
                    download={"mbps": 35, "bytes": 10**8}, latency={
                        "gateway": lat(25, jitter=18, loss=3), "internet": lat(35, jitter=18, loss=3)})
        a = self.verdict(r, plan_down=500)
        self.assertEqual(a["verdict"]["stage"], "link")
        # The slow download should be attributed to the Wi-Fi link, not the ISP.
        slow = [f for f in a["findings"] if "of your plan" in f["title"]]
        self.assertEqual(slow[0]["stage"], "link")

    def test_isp_packet_loss(self):
        r = healthy(latency={"gateway": lat(0.6), "internet": lat(14, loss=4)})
        a = self.verdict(r)
        self.assertEqual(a["verdict"]["stage"], "isp")
        self.assertIn("Packet loss", a["verdict"]["title"])

    def test_slow_plan_speed_blames_isp(self):
        a = self.verdict(healthy(download={"mbps": 120, "bytes": 10**8}), plan_down=500)
        self.assertEqual(a["verdict"]["stage"], "isp")
        self.assertEqual(a["verdict"]["severity"], "critical")

    def test_bufferbloat(self):
        r = healthy(loaded_latency={"download": lat(8), "upload": lat(260)})
        a = self.verdict(r)
        self.assertEqual(a["verdict"]["stage"], "router")
        self.assertIn("Bufferbloat during uploads", a["verdict"]["title"])
        self.assertEqual(r["bufferbloat"]["upload"]["grade"], "D")

    def test_no_bufferbloat_verdict_without_load(self):
        r = healthy(upload={"mbps": 0, "bytes": 0, "errors": ["blocked"]},
                    loaded_latency={"download": lat(8), "upload": lat(400)})
        a = self.verdict(r)
        self.assertFalse(any("Bufferbloat" in f["title"] for f in a["findings"]))

    def test_100mbps_cable(self):
        r = healthy(link={"type": "ethernet", "speed_mbps": 100.0},
                    download={"mbps": 93, "bytes": 10**8})
        a = self.verdict(r, plan_down=500)
        self.assertEqual(a["verdict"]["stage"], "link")
        self.assertIn("100 Mbps", a["verdict"]["title"])

    def test_slow_dns(self):
        a = self.verdict(healthy(dns=dns_ok(sys_ms=220)))
        self.assertEqual(a["verdict"]["stage"], "dns")
        dns = [f for f in a["findings"] if f["stage"] == "dns"][0]
        self.assertIn("1.1.1.1", dns["fix"])

    def test_dns_down(self):
        d = dns_ok()
        d["System resolver"]["cached"] = {"received": 0, "loss_pct": 100}
        a = self.verdict(healthy(dns=d))
        self.assertEqual(a["verdict"]["title"], "DNS is not working")

    def test_traceroute_jump_in_isp(self):
        jump = analyze.traceroute_jump(probes.parse_traceroute(TRACEROUTE))
        self.assertEqual(jump["hop"], 4)
        self.assertEqual(jump["stage"], "isp")

    def test_traceroute_ignores_transient_spike(self):
        hops = [{"hop": 1, "ip": "192.168.1.1", "rtt_ms": 1}, {"hop": 2, "ip": "8.8.4.4", "rtt_ms": 9},
                {"hop": 3, "ip": "8.8.8.1", "rtt_ms": 90}, {"hop": 4, "ip": "1.1.1.1", "rtt_ms": 11}]
        self.assertIsNone(analyze.traceroute_jump(hops))

    def test_reports_render(self):
        r = healthy(link={"type": "wifi", "signal_dbm": -60, "band": "5 GHz", "tx_rate_mbps": 866})
        r["traceroute"] = probes.parse_traceroute(TRACEROUTE)
        a = self.verdict(r, plan_down=500)
        text = report.terminal_report(r, a, color=False)
        self.assertIn("NETWORK BOTTLENECK REPORT", text)
        page = report.html_report(r, a)
        self.assertTrue(page.startswith("<!DOCTYPE html>"))
        self.assertIn("Route to the internet", page)


if __name__ == "__main__":
    unittest.main()
