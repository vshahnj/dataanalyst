"""Runs the full test sequence and collects results into one dict."""

import platform
import time
from datetime import datetime, timezone

from . import probes, system

CONNECTION_HOSTS = ["www.google.com", "www.cloudflare.com", "www.wikipedia.org", "www.amazon.com"]
INTERNET_TARGET = "1.1.1.1"


def run_all(quick=False, traceroute=True, duration=10.0, streams=4, log=print):
    """Run every test. `log(step, message)` reports progress."""
    r = {"started": datetime.now(timezone.utc).isoformat(timespec="seconds"),
         "system": {"os": "%s %s" % (platform.system(), platform.release()),
                    "python": platform.python_version(),
                    "local_ip": system.local_ip()}}
    count = 10 if quick else 25
    duration = min(duration, 6.0) if quick else duration

    log("Detecting your connection")
    gw, iface = system.default_gateway()
    r["gateway"] = gw
    r["link"] = system.link_info(iface)
    r["server"] = probes.server_meta()

    log("Measuring latency to your router%s" % (" (%s)" % gw if gw else ""))
    r["latency"] = {}
    if gw:
        r["latency"]["gateway"] = probes.measure_latency(gw, count=count, tcp_ports=(80, 443, 53))
    log("Measuring latency to the internet (%s)" % INTERNET_TARGET)
    r["latency"]["internet"] = probes.measure_latency(INTERNET_TARGET, count=count)

    log("Testing DNS resolvers")
    r["dns"] = probes.measure_dns()

    log("Timing connections to popular websites")
    r["connections"] = [probes.connection_timing(h) for h in CONNECTION_HOSTS]

    method = r["latency"]["internet"].get("method", "unreachable")
    pinger_ok = method != "unreachable"
    r["loaded_latency"] = {}
    for direction in ("download", "upload"):
        log("Measuring %s speed (%d streams, %.0fs) and latency under load"
            % (direction, streams, duration))
        pinger = probes.BackgroundPinger(INTERNET_TARGET, method) if pinger_ok else None
        if pinger:
            pinger.start()
        r[direction] = probes.measure_throughput(direction, streams=streams, duration=duration,
                                                 on_progress=_progress(log))
        if pinger:
            r["loaded_latency"][direction] = probes.summarize(pinger.stop())
        log("  -> %.1f Mbps" % r[direction]["mbps"], end_progress=True)

    if not quick:
        log("Measuring single-connection download speed")
        r["download_single"] = probes.measure_throughput(
            "download", streams=1, duration=min(duration, 6.0), on_progress=_progress(log))
        log("  -> %.1f Mbps" % r["download_single"]["mbps"], end_progress=True)

    if traceroute and not quick:
        log("Tracing the route to the internet (this can take up to a minute)")
        r["traceroute"] = probes.traceroute(INTERNET_TARGET, max_hops=20)

    r["finished"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
    return r


def _progress(log):
    last = [0.0]

    def cb(rate, elapsed, total):
        now = time.monotonic()
        if now - last[0] >= 0.5:
            last[0] = now
            log("  %5.1f Mbps  [%s%s]" % (rate, "#" * int(20 * elapsed / total),
                                          "." * (20 - int(20 * elapsed / total))), progress=True)
    return cb
