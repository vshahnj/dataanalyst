dataanalyst
===========

For Course Era class

## netbottleneck: find what's slowing down your internet

`netbottleneck` tests every stage of your connection and tells you **which one is the
bottleneck** and how to fix it:

```
You -> [Wi-Fi / Ethernet] -> [Router / modem] -> [Internet provider] -> [DNS] -> [Internet / servers]
```

It needs only Python 3.8+ (no packages to install) and runs on Windows, macOS and Linux.

### Run it

```bash
git clone https://github.com/vshahnj/dataanalyst.git
cd dataanalyst
python3 -m netbottleneck --plan-down 500 --plan-up 20 --html --open
```

On Windows use `py -m netbottleneck ...` instead of `python3`.

Pass your plan's advertised speeds with `--plan-down` / `--plan-up` so results are
compared with what you pay for. A full run takes about 1-2 minutes; `--quick` takes
about 40 seconds.

For the most useful diagnosis, pause other downloads and streaming first. If the
verdict points at Wi-Fi, run it again on an Ethernet cable plugged into the router to confirm.

| Option | What it does |
| --- | --- |
| `--plan-down MBPS`, `--plan-up MBPS` | Your plan's speeds, to compare against |
| `--quick` | Shorter tests, skips traceroute and single-stream test |
| `--no-traceroute` | Skip the route trace |
| `--duration SEC` | Length of each speed test (default 10 s, after a 2 s warm-up) |
| `--streams N` | Parallel connections for speed tests (default 4) |
| `--html [FILE]` / `--open` | Write an HTML report (and open it in your browser) |
| `--json FILE` | Save raw measurements and findings (`-` for stdout) |

### What it measures

| Stage | Tests | Typical problems it detects |
| --- | --- | --- |
| Wi-Fi / Ethernet | Signal strength, band, link rate, negotiated Ethernet speed | Weak signal, 2.4 GHz band, Wi-Fi link too slow for your plan, cable stuck at 100 Mbps |
| Router / modem | Ping, jitter and loss to your router; latency while the line is busy | Wi-Fi interference, overloaded router, **bufferbloat** (graded A+ to F) |
| Internet provider | Ping/loss to 1.1.1.1 minus the router part, download/upload speed, traceroute | Packet loss on the line, high ISP latency, speeds below plan, where on the route latency jumps |
| DNS | System resolver against Cloudflare, Google and Quad9, for cached and new names | Slow or failing DNS, with the fastest alternative to switch to |
| Internet / servers | DNS/TCP/TLS/first-byte timing to popular sites, single vs multi-connection speed | Slow websites, single-connection limits |

Speed tests use Cloudflare's public speed test service (`speed.cloudflare.com`). Latency
uses the system `ping` and falls back to timing TCP connections where ping is unavailable
or blocked. Wi-Fi details come from `iw` (Linux), `system_profiler` (macOS) or
`netsh wlan` (Windows), and are skipped if those tools aren't available.

### Tests

```bash
python3 -m unittest discover -s tests
```
