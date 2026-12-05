"""Terminal and HTML reports."""

import html
import json
import os
import sys

from .analyze import STAGE_NAMES

_COLORS = {"critical": "31", "warning": "33", "good": "32", "info": "36", "unknown": "90",
           "bold": "1", "dim": "2"}
_ICONS = {"critical": "X", "warning": "!", "good": "OK", "info": "i", "unknown": "?"}


def use_color(stream=sys.stdout):
    if os.environ.get("NO_COLOR") or not hasattr(stream, "isatty") or not stream.isatty():
        return False
    if os.name == "nt":
        os.system("")  # enables ANSI escape handling in Windows 10+ consoles
    return True


def _c(text, style, color):
    return "\033[%sm%s\033[0m" % (_COLORS[style], text) if color else text


def _fmt(v, unit="", digits=1):
    return "-" if v is None else ("%.*f%s" % (digits, v, unit))


def terminal_report(results, analysis, color=True):
    lines = []
    add = lines.append
    add("")
    add(_c("=" * 64, "dim", color))
    add(_c(" NETWORK BOTTLENECK REPORT", "bold", color))
    add(_c("=" * 64, "dim", color))

    v = analysis["verdict"]
    add("")
    add(_c(v["summary"], v["severity"], color))

    # Path diagram
    add("")
    chain = []
    for s in analysis["stages"]:
        chain.append(_c("[%s %s]" % (_ICONS[s["status"]], s["name"]), s["status"], color))
    add(" You -> " + " -> ".join(chain))

    # Key numbers
    add("")
    add(_c(" Measurements", "bold", color))
    link = results.get("link") or {}
    if link.get("type") == "wifi":
        desc = "Wi-Fi"
        if link.get("band"):
            desc += " %s" % link["band"]
        if link.get("signal_dbm") is not None:
            desc += ", signal %d dBm" % link["signal_dbm"]
        if link.get("tx_rate_mbps"):
            desc += ", link rate %.0f Mbps" % link["tx_rate_mbps"]
    elif link.get("type") == "ethernet":
        desc = "Ethernet" + (" at %.0f Mbps" % link["speed_mbps"] if link.get("speed_mbps") else "")
    else:
        desc = "unknown"
    add("  Connection      %s" % desc)
    srv = results.get("server") or {}
    if srv:
        add("  Provider        %s (AS%s), test server %s %s" % (
            srv.get("asOrganization", "?"), srv.get("asn", "?"), srv.get("colo", ""), srv.get("city", "")))
    lat = results.get("latency") or {}
    for key, label in (("gateway", "Router ping"), ("internet", "Internet ping")):
        s = lat.get(key)
        if s:
            add("  %-15s %s median, %s jitter, %s loss  (%s)" % (
                label, _fmt(s.get("median_ms"), " ms"), _fmt(s.get("jitter_ms"), " ms"),
                _fmt(s.get("loss_pct"), "%"), s.get("method")))
    for key, label in (("download", "Download"), ("upload", "Upload"),
                       ("download_single", "1-stream down")):
        s = results.get(key)
        if s:
            extra = ""
            bb = (results.get("bufferbloat") or {}).get(key)
            if bb:
                extra = "  latency %+.0f ms under load (grade %s)" % (bb["increase_ms"], bb["grade"])
            add("  %-15s %s%s" % (label, _fmt(s.get("mbps"), " Mbps"), extra))
    dns = (results.get("dns") or {}).get("System resolver")
    if dns:
        add("  DNS (system)    %s new names, %s cached" % (
            _fmt(dns["uncached"].get("median_ms"), " ms", 0), _fmt(dns["cached"].get("median_ms"), " ms", 0)))

    # Findings
    add("")
    add(_c(" Findings", "bold", color))
    for f in analysis["findings"]:
        add("")
        add("  %s %s  %s" % (_c("[%s]" % _ICONS[f["severity"]], f["severity"], color),
                             _c(f["title"], "bold", color),
                             _c("(%s)" % STAGE_NAMES[f["stage"]], "dim", color)))
        add("      %s" % f["detail"])
        if f.get("fix"):
            add("      " + _c("Fix: ", "bold", color) + f["fix"])
    add("")
    return "\n".join(lines)


def to_json(results, analysis):
    return json.dumps({"results": results, "analysis": analysis}, indent=2)


# --------------------------------------------------------------------------
# HTML
# --------------------------------------------------------------------------

_HTML_STYLE = """
:root{--bg:#f7f7f5;--card:#fff;--text:#1d1d1f;--muted:#6b6b70;--line:#e3e3e0;
--critical:#c62828;--warning:#b26a00;--good:#2e7d32;--info:#1565c0;--unknown:#8a8a8f}
@media (prefers-color-scheme:dark){:root{--bg:#161618;--card:#202023;--text:#ececef;
--muted:#9a9aa0;--line:#333338;--critical:#ef5350;--warning:#ffb74d;--good:#66bb6a;
--info:#64b5f6;--unknown:#77777c}}
*{box-sizing:border-box}body{margin:0;font:15px/1.5 system-ui,-apple-system,Segoe UI,sans-serif;
background:var(--bg);color:var(--text)}main{max-width:960px;margin:0 auto;padding:32px 20px}
h1{font-size:26px;margin:0 0 4px}h2{font-size:18px;margin:32px 0 12px}
.muted{color:var(--muted)}.verdict{padding:18px 20px;border-radius:10px;margin:20px 0;
background:var(--card);border-left:6px solid var(--c);font-size:17px;font-weight:600}
.path{display:flex;align-items:stretch;gap:0;flex-wrap:wrap;margin:8px 0}
.stage{flex:1;min-width:120px;background:var(--card);border:2px solid var(--c);
border-radius:10px;padding:12px;text-align:center}.stage b{display:block}
.stage span{font-size:13px;color:var(--c);font-weight:600;text-transform:uppercase}
.arrow{align-self:center;padding:0 6px;color:var(--muted)}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:12px}
.tile{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px}
.tile .k{font-size:13px;color:var(--muted)}.tile .v{font-size:24px;font-weight:650}
.tile .s{font-size:13px;color:var(--muted)}
.finding{background:var(--card);border:1px solid var(--line);border-left:5px solid var(--c);
border-radius:8px;padding:12px 16px;margin:10px 0}.finding .t{font-weight:650}
.finding .st{font-size:12px;color:var(--muted);margin-left:6px}.fix{margin-top:6px}
table{width:100%;border-collapse:collapse;background:var(--card);border-radius:8px;overflow:hidden}
th,td{text-align:left;padding:7px 10px;border-bottom:1px solid var(--line);font-size:14px}
th{color:var(--muted);font-weight:600}td.n,th.n{text-align:right;font-variant-numeric:tabular-nums}
"""


def _e(v):
    return html.escape("" if v is None else str(v))


def html_report(results, analysis):
    v = analysis["verdict"]
    p = []
    add = p.append
    add("<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width,initial-scale=1'>"
        "<title>Network bottleneck report</title><style>%s</style></head><body><main>" % _HTML_STYLE)
    add("<h1>Network bottleneck report</h1><div class='muted'>%s &middot; %s</div>"
        % (_e(results.get("started")), _e((results.get("system") or {}).get("os"))))
    add("<div class='verdict' style='--c:var(--%s)'>%s</div>" % (v["severity"], _e(v["summary"])))

    add("<h2>Where the slowdown is</h2><div class='path'>")
    add("<div class='stage' style='--c:var(--line)'><b>You</b><span class='muted'>device</span></div>")
    for s in analysis["stages"]:
        add("<div class='arrow'>&rarr;</div><div class='stage' style='--c:var(--%s)'><b>%s</b>"
            "<span>%s</span></div>" % (s["status"], _e(s["name"]), _e(s["status"])))
    add("</div>")

    add("<h2>Key measurements</h2><div class='grid'>")

    def tile(k, val, sub=""):
        add("<div class='tile'><div class='k'>%s</div><div class='v'>%s</div><div class='s'>%s</div></div>"
            % (_e(k), _e(val), _e(sub)))

    bb = results.get("bufferbloat") or {}
    for key, label in (("download", "Download"), ("upload", "Upload")):
        s = results.get(key)
        if s:
            sub = ("latency %+.0f ms under load (grade %s)" % (bb[key]["increase_ms"], bb[key]["grade"])
                   if key in bb else "%d streams" % s.get("streams", 0))
            tile(label, _fmt(s.get("mbps"), " Mbps"), sub)
    lat = results.get("latency") or {}
    for key, label in (("gateway", "Router ping"), ("internet", "Internet ping")):
        s = lat.get(key)
        if s:
            tile(label, _fmt(s.get("median_ms"), " ms"),
                 "jitter %s, loss %s" % (_fmt(s.get("jitter_ms"), " ms"), _fmt(s.get("loss_pct"), "%")))
    dns = (results.get("dns") or {}).get("System resolver")
    if dns:
        tile("DNS lookup", _fmt(dns["uncached"].get("median_ms"), " ms", 0),
             "new names; cached %s" % _fmt(dns["cached"].get("median_ms"), " ms", 0))
    link = results.get("link") or {}
    if link.get("type") == "wifi":
        tile("Wi-Fi", _fmt(link.get("signal_dbm"), " dBm", 0),
             " ".join(x for x in [link.get("band"), "link %.0f Mbps" % link["tx_rate_mbps"]
                                  if link.get("tx_rate_mbps") else None] if x))
    elif link.get("type") == "ethernet":
        tile("Ethernet", _fmt(link.get("speed_mbps"), " Mbps", 0), "negotiated link speed")
    add("</div>")

    add("<h2>Findings</h2>")
    for f in analysis["findings"]:
        add("<div class='finding' style='--c:var(--%s)'><span class='t'>%s</span>"
            "<span class='st'>%s &middot; %s</span><div>%s</div>%s</div>"
            % (f["severity"], _e(f["title"]), _e(STAGE_NAMES[f["stage"]]), _e(f["severity"]),
               _e(f["detail"]),
               "<div class='fix'><b>Fix:</b> %s</div>" % _e(f["fix"]) if f.get("fix") else ""))

    dns_all = results.get("dns") or {}
    if dns_all:
        add("<h2>DNS resolvers</h2><table><tr><th>Resolver</th><th class='n'>Cached (median)</th>"
            "<th class='n'>New names (median)</th><th class='n'>Failures</th></tr>")
        for name, d in dns_all.items():
            add("<tr><td>%s %s</td><td class='n'>%s</td><td class='n'>%s</td><td class='n'>%s</td></tr>"
                % (_e(name), "<span class='muted'>%s</span>" % _e(d.get("server")) if d.get("server") else "",
                   _fmt(d["cached"].get("median_ms"), " ms", 0), _fmt(d["uncached"].get("median_ms"), " ms", 0),
                   _fmt(d["uncached"].get("loss_pct"), "%", 0)))
        add("</table>")

    conns = results.get("connections") or []
    if conns:
        add("<h2>Website connection timing</h2><table><tr><th>Site</th><th class='n'>DNS</th>"
            "<th class='n'>TCP</th><th class='n'>TLS</th><th class='n'>First byte</th>"
            "<th class='n'>Total</th></tr>")
        for c in conns:
            if "error" in c:
                add("<tr><td>%s</td><td colspan='5' class='muted'>failed: %s</td></tr>"
                    % (_e(c["host"]), _e(c["error"])))
            else:
                add("<tr><td>%s</td>%s</tr>" % (_e(c["host"]), "".join(
                    "<td class='n'>%s</td>" % _fmt(c.get(k), " ms", 0)
                    for k in ("dns_ms", "tcp_ms", "tls_ms", "ttfb_ms", "total_ms"))))
        add("</table>")

    hops = results.get("traceroute") or []
    if hops:
        add("<h2>Route to the internet</h2><table><tr><th>Hop</th><th>Address</th>"
            "<th class='n'>Latency</th></tr>")
        for h in hops:
            add("<tr><td>%s</td><td>%s</td><td class='n'>%s</td></tr>"
                % (h["hop"], _e(h.get("ip") or "*"), _fmt(h.get("rtt_ms"), " ms")))
        add("</table>")

    add("<p class='muted' style='margin-top:32px'>Generated by netbottleneck. Speed tests use "
        "speed.cloudflare.com. Results reflect this device at this moment; re-test at different "
        "times and on Ethernet to confirm.</p></main></body></html>")
    return "".join(p)
