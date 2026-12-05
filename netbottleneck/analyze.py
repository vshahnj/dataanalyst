"""Turn raw measurements into findings and pick the primary bottleneck.

The path from your device to a website is modelled as five stages. Each
finding is attached to the stage that the evidence points at:

    link      your Wi-Fi or Ethernet connection
    router    your router / modem and home network
    isp       your internet service provider's network
    dns       name resolution
    internet  remote servers and long-distance routes
"""

from . import system

STAGES = [
    ("link", "Wi-Fi / Ethernet"),
    ("router", "Router / modem"),
    ("isp", "Internet provider"),
    ("dns", "DNS"),
    ("internet", "Internet / servers"),
]
STAGE_NAMES = dict(STAGES)
SEVERITY_RANK = {"critical": 3, "warning": 2, "info": 1, "good": 0}


def _f(severity, stage, title, detail, fix=None, limits_speed=False):
    finding = {"severity": severity, "stage": stage, "title": title,
               "detail": detail, "fix": fix}
    if limits_speed:
        finding["limits_speed"] = True  # this stage caps the measured throughput
    return finding


def bufferbloat_grade(increase_ms):
    if increase_ms is None:
        return None
    for limit, grade in ((5, "A+"), (30, "A"), (60, "B"), (200, "C"), (400, "D")):
        if increase_ms < limit:
            return grade
    return "F"


def _get(d, *path):
    for key in path:
        if not isinstance(d, dict) or key not in d:
            return None
        d = d[key]
    return d


# --------------------------------------------------------------------------
# Individual checks
# --------------------------------------------------------------------------

def check_link(r, plan_down):
    out = []
    link = r.get("link") or {}
    kind = link.get("type")
    dl = _get(r, "download", "mbps")

    if kind == "wifi":
        dbm = link.get("signal_dbm")
        if dbm is not None:
            if dbm <= -75:
                out.append(_f("critical", "link", "Weak Wi-Fi signal (%d dBm)" % dbm,
                              "Below -75 dBm the connection drops to low speeds and retransmits often.",
                              "Move closer to the router, remove obstructions, or add a mesh node / "
                              "access point. A cable is the most reliable fix."))
            elif dbm <= -67:
                out.append(_f("warning", "link", "Fair Wi-Fi signal (%d dBm)" % dbm,
                              "-67 dBm or better is recommended for full speed and video calls.",
                              "Move closer to the router or raise it off the floor and away from metal."))
            else:
                out.append(_f("good", "link", "Strong Wi-Fi signal (%d dBm)" % dbm,
                              "Signal strength is not limiting you."))
        if link.get("band") == "2.4 GHz":
            out.append(_f("warning" if (plan_down or 0) > 100 or (dl or 0) < 100 else "info",
                          "link", "Connected on the 2.4 GHz band",
                          "2.4 GHz is crowded and usually tops out around 50-150 Mbps in practice.",
                          "Connect to the router's 5 GHz (or 6 GHz) network if you're within range."))
        rate = link.get("tx_rate_mbps") or link.get("rx_rate_mbps")
        if rate:
            usable = rate * 0.6  # Wi-Fi overhead: real throughput is ~50-65% of the link rate
            if plan_down and usable < plan_down * 0.9:
                out.append(_f("critical" if usable < plan_down * 0.6 else "warning", "link",
                              "Wi-Fi link rate too low for your plan (%.0f Mbps)" % rate,
                              "At %.0f Mbps link rate you can expect about %.0f Mbps of real "
                              "throughput, but your plan is %.0f Mbps." % (rate, usable, plan_down),
                              "Get closer to the router, use 5/6 GHz, or use a newer Wi-Fi adapter. "
                              "Use Ethernet for full plan speed.", limits_speed=True))
            elif dl and dl >= usable * 0.85:
                out.append(_f("warning", "link", "Wi-Fi is the speed limit",
                              "Measured download (%.0f Mbps) is close to what a %.0f Mbps Wi-Fi link "
                              "can carry." % (dl, rate),
                              "A stronger signal, a 5/6 GHz connection or Ethernet will raise the cap.", limits_speed=True))

    elif kind == "ethernet":
        speed = link.get("speed_mbps")
        if speed:
            if speed <= 100:
                sev = "critical" if (plan_down or 0) > speed * 0.9 or (dl and dl >= speed * 0.85) else "warning"
                out.append(_f(sev, "link", "Ethernet negotiated at only %.0f Mbps" % speed,
                              "Gigabit hardware falling back to 100 Mbps nearly always means a damaged "
                              "or old (Cat5) cable, a bad port, or a 100 Mbps switch.",
                              "Try a different Cat5e/Cat6 cable and a different port on the router.",
                              limits_speed=sev == "critical"))
            elif dl and dl >= speed * 0.85:
                out.append(_f("warning", "link", "Ethernet port speed is the limit",
                              "Download (%.0f Mbps) is close to the %.0f Mbps link speed." % (dl, speed),
                              "A faster (2.5/10 Gbps) port is needed to go beyond this.", limits_speed=True))
            else:
                out.append(_f("good", "link", "Ethernet link at %.0f Mbps" % speed,
                              "The wired connection has headroom."))
        else:
            out.append(_f("good", "link", "Wired (Ethernet) connection",
                          "Wired links are rarely the bottleneck."))
    return out


def check_router(r):
    out = []
    gw = _get(r, "latency", "gateway")
    wifi = _get(r, "link", "type") == "wifi"
    if not gw:
        return out
    if gw.get("method") == "unreachable":
        out.append(_f("info", "router", "Router did not answer latency probes",
                      "Many routers ignore ping. The router stage was judged from other tests."))
    else:
        med, jit, loss = gw.get("median_ms"), gw.get("jitter_ms"), gw.get("loss_pct") or 0
        good_med = 10 if wifi else 3
        if loss >= 2 or (med or 0) > 30 or (jit or 0) > 20:
            out.append(_f("critical", "router",
                          "Unstable connection to your router",
                          "Router ping: %.1f ms median, %.1f ms jitter, %.1f%% loss. Problems this "
                          "close to you affect everything else." % (med or 0, jit or 0, loss),
                          "On Wi-Fi this is usually interference or distance: move closer or try "
                          "another channel. Otherwise restart the router and check for devices "
                          "saturating your network (backups, cloud sync, game downloads)."))
        elif loss > 0 or (med or 0) > good_med or (jit or 0) > good_med:
            out.append(_f("warning", "router", "Slightly elevated latency to your router",
                          "Router ping: %.1f ms median, %.1f ms jitter, %.1f%% loss (expected "
                          "under %d ms)." % (med or 0, jit or 0, loss, good_med),
                          "Check Wi-Fi signal and channel congestion, or use a cable."))
        else:
            out.append(_f("good", "router", "Fast, stable connection to your router",
                          "Router ping: %.1f ms median, %.1f ms jitter, no loss." % (med or 0, jit or 0)))

    for direction in ("download", "upload"):
        loaded = _get(r, "loaded_latency", direction)
        idle = _get(r, "latency", "internet", "median_ms")
        if (not loaded or loaded.get("median_ms") is None or idle is None
                or not _get(r, direction, "bytes")):
            continue  # no load was generated, so there is nothing to judge
        increase = loaded["median_ms"] - idle
        grade = bufferbloat_grade(max(increase, 0))
        r.setdefault("bufferbloat", {})[direction] = {"increase_ms": round(increase, 1), "grade": grade}
        if increase >= 60:
            out.append(_f("critical" if increase >= 200 else "warning", "router",
                          "Bufferbloat during %ss (grade %s)" % (direction, grade),
                          "Latency rises by %.0f ms while the connection is busy. Calls, games and "
                          "browsing stutter whenever someone downloads or uploads." % increase,
                          "Enable Smart Queue Management (SQM), e.g. 'fq_codel' or 'cake', often "
                          "labelled QoS or 'Smart Queue' in router settings. Set it to about 90%% of "
                          "your measured %s speed." % direction))
        elif increase < 30:
            out.append(_f("good", "router", "Little latency increase under %s load (grade %s)"
                          % (direction, grade),
                          "Latency rises only %.0f ms when the line is busy." % max(increase, 0)))
    return out


def check_isp(r, plan_down, plan_up, link_limited):
    out = []
    gw = _get(r, "latency", "gateway") or {}
    net = _get(r, "latency", "internet") or {}
    gw_ok = gw.get("method") not in (None, "unreachable")

    if net.get("median_ms") is not None:
        base = gw.get("median_ms") if gw_ok and gw.get("median_ms") is not None else 0
        isp_ms = net["median_ms"] - base
        if isp_ms > 80:
            out.append(_f("critical", "isp", "High latency beyond your router (+%.0f ms)" % isp_ms,
                          "Packets take %.0f ms to cross your provider's network to a nearby server. "
                          "Cable and fibre are normally under 20 ms; DSL under 35 ms." % isp_ms,
                          "Normal for satellite and some mobile/fixed-wireless links. Otherwise, "
                          "report it to your ISP along with this report."))
        elif isp_ms > 35:
            out.append(_f("warning", "isp", "Moderate latency in your provider's network (+%.0f ms)"
                          % isp_ms,
                          "Typical for DSL, cable under load or mobile broadband; fibre is usually "
                          "under 10 ms.", "If this is new, restart the modem and contact your ISP."))
        else:
            out.append(_f("good", "isp", "Low latency to the internet (%.0f ms)" % net["median_ms"],
                          "Your provider's network adds only %.0f ms." % max(isp_ms, 0)))

    net_loss = net.get("loss_pct") or 0
    gw_loss = (gw.get("loss_pct") or 0) if gw_ok else 0
    if net_loss - gw_loss >= 1:
        out.append(_f("critical", "isp", "Packet loss beyond your router (%.1f%%)" % net_loss,
                      "Packets are lost after leaving your home (router loss %.1f%%). Even 1%% loss "
                      "can cut TCP speed sharply and causes call dropouts." % gw_loss,
                      "Check the modem's signal levels and cabling (coax splitters, phone line "
                      "filters), restart the modem, then report it to your ISP."))
    elif net_loss - gw_loss > 0:
        out.append(_f("warning", "isp", "Minor packet loss beyond your router (%.1f%%)" % net_loss,
                      "A little loss may be harmless, but persistent loss slows downloads.",
                      "Re-run the test; if it persists, contact your ISP."))

    if (net.get("jitter_ms") or 0) > 20 and (not gw_ok or (gw.get("jitter_ms") or 0) < 10):
        out.append(_f("warning", "isp", "High jitter beyond your router (%.0f ms)" % net["jitter_ms"],
                      "Latency varies a lot on your provider's side, which disrupts calls and games.",
                      "Often caused by congestion at peak times; compare with an off-peak test."))

    where = "link" if link_limited else "isp"
    for direction, plan, low, very_low in (("download", plan_down, 25, 10),
                                           ("upload", plan_up, 5, 2)):
        res = r.get(direction)
        if not res or res.get("mbps") is None:
            continue
        mbps = res["mbps"]
        if res.get("bytes", 0) == 0:
            out.append(_f("warning", "internet", "%s test could not run" % direction.title(),
                          "The speed test server could not be reached: %s"
                          % (", ".join(res.get("errors") or []) or "unknown error"),
                          "A firewall, VPN or proxy may be blocking speed.cloudflare.com."))
            continue
        cause = (" Your Wi-Fi/Ethernet link appears to be the cause (see above)."
                 if link_limited else "")
        if plan:
            pct = 100 * mbps / plan
            if pct < 50:
                out.append(_f("critical", where, "%s is %.0f%% of your plan (%.0f of %.0f Mbps)"
                              % (direction.title(), pct, mbps, plan),
                              "You are getting less than half of what you pay for." + cause,
                              None if link_limited else
                              "Test again on Ethernet directly at the router. If it is still slow, "
                              "restart the modem and contact your ISP with these results."))
            elif pct < 80:
                out.append(_f("warning", where, "%s is %.0f%% of your plan (%.0f of %.0f Mbps)"
                              % (direction.title(), pct, mbps, plan),
                              "Somewhat below the advertised speed." + cause,
                              None if link_limited else
                              "Re-test on Ethernet and at off-peak hours to separate Wi-Fi and "
                              "congestion from a line problem."))
            else:
                out.append(_f("good", "isp", "%s matches your plan (%.0f of %.0f Mbps)"
                              % (direction.title(), mbps, plan), "Your provider delivers the speed you pay for."))
        else:
            if mbps < very_low:
                out.append(_f("critical", where, "Very slow %s (%.1f Mbps)" % (direction, mbps),
                              "Below %d Mbps, everyday use like HD video or video calls struggles."
                              % very_low + cause,
                              "Re-run with --plan-down/--plan-up so results can be compared with "
                              "what you pay for."))
            elif mbps < low:
                out.append(_f("warning", where, "Slow %s (%.1f Mbps)" % (direction, mbps),
                              "Workable for one person but tight for a household." + cause,
                              "Re-run with --plan-down/--plan-up to compare with your plan."))
            else:
                out.append(_f("good", "isp", "%s speed %.0f Mbps" % (direction.title(), mbps),
                              "Pass your plan speed with --plan-%s for a sharper verdict."
                              % ("down" if direction == "download" else "up")))
    return out


def check_dns(r):
    out = []
    dns = r.get("dns") or {}
    sysr = dns.get("System resolver")
    if not sysr:
        return out
    if _get(sysr, "cached", "received") == 0:
        public_ok = [n for n, res in dns.items()
                     if n != "System resolver" and _get(res, "cached", "received")]
        out.append(_f("critical", "dns", "DNS is not working",
                      "Your device could not look up any website names%s." % (
                          ", but public resolvers (%s) answered" % ", ".join(public_ok)
                          if public_ok else ""),
                      "Set DNS to Cloudflare (1.1.1.1) or Google (8.8.8.8) on your device or "
                      "router, then restart the router." if public_ok else
                      "Check that you are connected, then restart the router. A VPN, firewall "
                      "or captive portal (hotel/café sign-in page) may be blocking DNS."))
        return out
    sys_unc = _get(sysr, "uncached", "median_ms")
    sys_cached = _get(sysr, "cached", "median_ms")
    sys_loss = max(_get(sysr, "uncached", "loss_pct") or 0, _get(sysr, "cached", "loss_pct") or 0)

    best_name, best_ms = None, None
    for name, res in dns.items():
        if name == "System resolver":
            continue
        ms = _get(res, "uncached", "median_ms")
        if ms is not None and (best_ms is None or ms < best_ms):
            best_name, best_ms = name, ms

    if sys_loss > 0:
        out.append(_f("warning", "dns", "Some DNS lookups failed or timed out (%.0f%%)" % sys_loss,
                      "Failed lookups add seconds of delay before pages start loading.",
                      "Switch your device or router to a public resolver such as %s."
                      % (best_name or "Cloudflare (1.1.1.1)")))
    if sys_unc is None:
        return out
    slower = best_ms is not None and sys_unc - best_ms > 30 and sys_unc > best_ms * 1.5
    if sys_unc > 150 or (slower and sys_unc > 80):
        sev = "critical"
    elif sys_unc > 60 or slower:
        sev = "warning"
    else:
        sev = None
    if sev:
        suggestion = ""
        if best_name and best_ms is not None and best_ms < sys_unc:
            suggestion = " %s answered in %.0f ms." % (best_name, best_ms)
        out.append(_f(sev, "dns", "Slow DNS lookups (%.0f ms for new names)" % sys_unc,
                      "Every new website waits for DNS before it can start loading." + suggestion,
                      "Set DNS to %s (%s) on your router or device." % (
                          best_name or "Cloudflare",
                          (dns.get(best_name) or {}).get("server", "1.1.1.1"))))
    else:
        out.append(_f("good", "dns", "DNS is fast (%.0f ms for new names%s)"
                      % (sys_unc, ", %.0f ms cached" % sys_cached if sys_cached is not None else ""),
                      "Name lookups are not slowing you down."))
    return out


def check_internet(r):
    out = []
    single = _get(r, "download_single", "mbps")
    multi = _get(r, "download", "mbps")
    if single and multi and multi > 20 and single < multi * 0.5:
        out.append(_f("info", "internet",
                      "Single connections get only %.0f%% of your bandwidth" % (100 * single / multi),
                      "One connection reached %.0f Mbps versus %.0f Mbps with several. Single-stream "
                      "speed is limited by latency and packet loss, so large downloads from one "
                      "server (game stores, cloud backups) will feel slower than a speed test."
                      % (single, multi),
                      "Lowering latency and loss (see other findings) helps; download managers that "
                      "open several connections help too."))

    conns = r.get("connections") or []
    failed = [c for c in conns if "error" in c]
    if failed:
        out.append(_f("critical" if len(failed) == len(conns) else "warning", "internet",
                      "Could not connect to %d of %d test websites" % (len(failed), len(conns)),
                      "; ".join("%s: %s" % (c["host"], c["error"]) for c in failed[:3]),
                      "If DNS is also failing, fix that first. Otherwise a firewall, VPN, proxy "
                      "or parental-control filter may be blocking connections."))
    slow_servers = []
    for c in conns:
        if "error" not in c and c.get("ttfb_ms") and c.get("tls_ms") \
                and c["ttfb_ms"] > max(300, 4 * c["tls_ms"]):
            slow_servers.append("%s (server took %.0f ms to respond)" % (c["host"], c["ttfb_ms"]))
    if slow_servers:
        out.append(_f("info", "internet", "Some websites responded slowly",
                      "; ".join(slow_servers) + ". This is on the website's side, not your network."))

    hops = r.get("traceroute") or []
    jump = traceroute_jump(hops)
    if jump:
        stage = jump["stage"]
        out.append(_f("warning" if jump["jump_ms"] >= 30 else "info", stage,
                      "Latency jumps by %.0f ms at hop %d (%s)" % (jump["jump_ms"], jump["hop"],
                                                                  jump["ip"] or "?"),
                      "The route to the internet slows down at this point and stays slower, so the "
                      "delay is added there. %s"
                      % ("This hop is inside or at the edge of your provider's network."
                         if stage == "isp" else
                         "This is beyond your provider, on a long-distance or peering route."
                         if stage == "internet" else "This is inside your home network."),
                      "Share the traceroute with your ISP if the jump is inside their network."
                      if stage == "isp" else None))
    return out


def traceroute_jump(hops):
    """Find the hop where latency increases significantly and stays high."""
    valid = [h for h in hops if h.get("rtt_ms") is not None]
    if len(valid) < 3:
        return None
    final = valid[-1]["rtt_ms"]
    best = None
    prev = valid[0]
    for h in valid[1:]:
        jump = h["rtt_ms"] - prev["rtt_ms"]
        # Persisting means the destination is at least as slow as this hop
        # (intermediate routers often answer ping slowly; those are spikes).
        if jump >= 15 and final >= h["rtt_ms"] - 10 and (best is None or jump > best["jump_ms"]):
            best = {"hop": h["hop"], "ip": h.get("ip"), "jump_ms": round(jump, 1)}
        prev = h
    if not best:
        return None
    first_public = next((h["hop"] for h in hops if h.get("ip") and not system.is_private(h["ip"])), None)
    if best["hop"] == 1:
        best["stage"] = "router"
    elif first_public is None or best["hop"] <= first_public + 2:
        best["stage"] = "isp"
    else:
        best["stage"] = "internet"
    return best


# --------------------------------------------------------------------------
# Overall
# --------------------------------------------------------------------------

def analyze(results, plan_down=None, plan_up=None):
    link_findings = check_link(results, plan_down)
    link_limited = any(f.get("limits_speed") for f in link_findings)
    findings = (link_findings
                + check_router(results)
                + check_isp(results, plan_down, plan_up, link_limited)
                + check_dns(results)
                + check_internet(results))

    stage_order = {key: i for i, (key, _) in enumerate(STAGES)}
    findings.sort(key=lambda f: (-SEVERITY_RANK[f["severity"]], stage_order[f["stage"]]))

    stages = []
    for key, name in STAGES:
        sev = [f["severity"] for f in findings if f["stage"] == key]
        status = max(sev, key=lambda s: SEVERITY_RANK[s]) if sev else "unknown"
        if status == "info":
            status = "good"  # tested; only informational notes, no problems
        stages.append({"key": key, "name": name, "status": status})

    problems = [f for f in findings if f["severity"] in ("critical", "warning")]
    if problems:
        top = problems[0]
        verdict = {"stage": top["stage"], "stage_name": STAGE_NAMES[top["stage"]],
                   "severity": top["severity"], "title": top["title"],
                   "summary": "Main bottleneck: %s - %s" % (STAGE_NAMES[top["stage"]], top["title"])}
    else:
        verdict = {"stage": None, "stage_name": None, "severity": "good", "title": None,
                   "summary": "No bottleneck found: every stage of your connection looks healthy."}
    return {"verdict": verdict, "stages": stages, "findings": findings}
