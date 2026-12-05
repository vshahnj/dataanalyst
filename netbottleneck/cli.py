"""Command-line entry point."""

import argparse
import sys
import webbrowser
from pathlib import Path

from . import __version__, analyze, report, runner


def build_parser():
    p = argparse.ArgumentParser(
        prog="netbottleneck",
        description="Test your network and find what is limiting its speed: Wi-Fi, router, "
                    "ISP, DNS or the wider internet.")
    p.add_argument("--plan-down", type=float, metavar="MBPS",
                   help="download speed of your internet plan, to compare against")
    p.add_argument("--plan-up", type=float, metavar="MBPS",
                   help="upload speed of your internet plan")
    p.add_argument("--quick", action="store_true",
                   help="shorter tests, no traceroute or single-stream test (~40 s)")
    p.add_argument("--no-traceroute", action="store_true", help="skip the traceroute")
    p.add_argument("--duration", type=float, default=10.0, metavar="SEC",
                   help="seconds per speed test, after a 2 s warm-up (default 10)")
    p.add_argument("--streams", type=int, default=4,
                   help="parallel connections for speed tests (default 4)")
    p.add_argument("--html", metavar="FILE", nargs="?", const="network-report.html",
                   help="write an HTML report (default name network-report.html)")
    p.add_argument("--open", action="store_true", help="open the HTML report when done")
    p.add_argument("--json", metavar="FILE", help="write raw results and findings as JSON "
                                                   "('-' for stdout)")
    p.add_argument("--version", action="version", version="%(prog)s " + __version__)
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    quiet = args.json == "-"
    out = sys.stderr if quiet else sys.stdout
    color = report.use_color(out)
    state = {"progress": False}
    interactive = hasattr(out, "isatty") and out.isatty()

    def log(msg, progress=False, end_progress=False):
        if progress:
            if not interactive:
                return
            out.write("\r" + msg)
            state["progress"] = True
        else:
            if state["progress"]:
                out.write("\r" + " " * 60 + "\r")
                state["progress"] = False
            out.write(("%s\n" % msg) if end_progress or msg.startswith(" ") else
                      ("%s %s\n" % (report._c("==>", "info", color), msg)))
        out.flush()

    log("Starting network test. Close other downloads and streaming for accurate results.")
    try:
        results = runner.run_all(quick=args.quick, traceroute=not args.no_traceroute,
                                 duration=args.duration, streams=args.streams, log=log)
    except KeyboardInterrupt:
        out.write("\nCancelled.\n")
        return 130
    results["plan"] = {"download_mbps": args.plan_down, "upload_mbps": args.plan_up}
    analysis = analyze.analyze(results, plan_down=args.plan_down, plan_up=args.plan_up)

    out.write(report.terminal_report(results, analysis, color=color) + "\n")

    if args.json:
        data = report.to_json(results, analysis)
        if args.json == "-":
            sys.stdout.write(data + "\n")
        else:
            Path(args.json).write_text(data, encoding="utf-8")
            out.write("JSON written to %s\n" % args.json)
    if args.html or args.open:
        path = Path(args.html or "network-report.html").resolve()
        path.write_text(report.html_report(results, analysis), encoding="utf-8")
        out.write("HTML report written to %s\n" % path)
        if args.open:
            webbrowser.open(path.as_uri())
    return 0
