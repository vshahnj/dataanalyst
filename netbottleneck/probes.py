"""Measurements: latency, packet loss, DNS, connection timing, throughput,
latency under load and traceroute."""

import http.client
import os
import random
import re
import socket
import ssl
import statistics
import string
import struct
import threading
import time
from urllib.parse import urlparse

from . import system

SPEED_HOST = "speed.cloudflare.com"
USER_AGENT = "netbottleneck/1.0"


# --------------------------------------------------------------------------
# Latency statistics
# --------------------------------------------------------------------------

def summarize(samples, sent=None):
    """Summarize a list of RTTs in ms (None = lost packet)."""
    sent = sent if sent is not None else len(samples)
    rtts = [s for s in samples if s is not None]
    result = {"sent": sent, "received": len(rtts),
              "loss_pct": round(100.0 * (sent - len(rtts)) / sent, 1) if sent else None}
    if rtts:
        result.update(
            min_ms=round(min(rtts), 2),
            median_ms=round(statistics.median(rtts), 2),
            avg_ms=round(statistics.mean(rtts), 2),
            max_ms=round(max(rtts), 2),
            # Jitter as mean absolute difference between consecutive samples
            # (the definition used by RFC 3550 and most speed tests).
            jitter_ms=round(statistics.mean(abs(a - b) for a, b in zip(rtts, rtts[1:])), 2)
            if len(rtts) > 1 else 0.0,
        )
    return result


# --------------------------------------------------------------------------
# Ping (ICMP via the system ping tool) with a TCP-connect fallback
# --------------------------------------------------------------------------

_UNIX_REPLY = re.compile(r"icmp_seq=(\d+).*?time[=<]\s*([\d.]+)\s*ms", re.I)
_WIN_REPLY = re.compile(r"time[=<]\s*([\d.]+)\s*ms", re.I)
_UNIX_SENT = re.compile(r"(\d+) packets transmitted")
_WIN_SENT = re.compile(r"Sent = (\d+)")


def parse_ping(text, windows=False):
    """Return (samples, sent) from ping output, or (None, None)."""
    if not text:
        return None, None
    if windows:
        samples = [float(m.group(1)) for m in _WIN_REPLY.finditer(text)]
        m = _WIN_SENT.search(text)
        if not m:
            return None, None
        sent = int(m.group(1))
        return samples + [None] * max(0, sent - len(samples)), sent
    m = _UNIX_SENT.search(text)
    if not m:
        return None, None
    sent = int(m.group(1))
    by_seq = {}
    for rm in _UNIX_REPLY.finditer(text):
        by_seq.setdefault(int(rm.group(1)), float(rm.group(2)))
    samples = [by_seq[k] for k in sorted(by_seq)]
    return samples + [None] * max(0, sent - len(samples)), sent


def icmp_ping(host, count=20, interval=0.2, timeout_s=1):
    if system.IS_WINDOWS:
        cmd = ["ping", "-n", str(count), "-w", str(int(timeout_s * 1000)), host]
    elif system.IS_MAC:
        cmd = ["ping", "-c", str(count), "-i", str(interval), "-W", str(int(timeout_s * 1000)), host]
    else:
        cmd = ["ping", "-c", str(count), "-i", str(interval), "-W", str(timeout_s), host]
    wall = count * (1.0 if system.IS_WINDOWS else interval) + timeout_s + 10
    samples, sent = parse_ping(system.run(cmd, timeout=wall), windows=system.IS_WINDOWS)
    if samples is None or (sent and not any(s is not None for s in samples)):
        return None  # tool missing, blocked, or unparseable: let caller fall back
    return samples


def tcp_ping(host, port, count=20, interval=0.2, timeout_s=1.0):
    """RTT of a TCP handshake. A refused connection still measures RTT."""
    samples = []
    for i in range(count):
        start = time.perf_counter()
        try:
            with socket.create_connection((host, port), timeout=timeout_s):
                pass
            samples.append((time.perf_counter() - start) * 1000)
        except ConnectionRefusedError:
            samples.append((time.perf_counter() - start) * 1000)
        except OSError:
            samples.append(None)
        if i < count - 1:
            time.sleep(interval)
    return samples


def measure_latency(host, count=20, tcp_ports=(443, 80, 53)):
    """Ping a host via ICMP, falling back to TCP connect timing."""
    samples = icmp_ping(host, count=count)
    if samples is not None:
        result = summarize(samples)
        result["method"] = "icmp"
        return result
    for port in tcp_ports:
        samples = tcp_ping(host, port, count=min(count, 3))
        if any(s is not None for s in samples):
            samples += tcp_ping(host, port, count=count - 3)
            result = summarize(samples)
            result["method"] = "tcp/%d" % port
            return result
    result = summarize([None] * count)
    result["method"] = "unreachable"
    return result


class BackgroundPinger(threading.Thread):
    """Samples latency continuously until stopped (for latency-under-load)."""

    def __init__(self, host, method, interval=0.2):
        super().__init__(daemon=True)
        self.host, self.method, self.interval = host, method, interval
        self.samples = []
        self._halt = threading.Event()

    def run(self):
        port = int(self.method.split("/")[1]) if self.method.startswith("tcp/") else None
        while not self._halt.is_set():
            if port:
                self.samples.extend(tcp_ping(self.host, port, count=1, timeout_s=2.0))
            else:
                s = icmp_ping(self.host, count=1, timeout_s=2)
                self.samples.append(s[0] if s else None)
            self._halt.wait(self.interval)

    def stop(self):
        self._halt.set()
        self.join(timeout=5)
        return self.samples


# --------------------------------------------------------------------------
# DNS
# --------------------------------------------------------------------------

def _random_label(n=12):
    return "".join(random.choice(string.ascii_lowercase + string.digits) for _ in range(n))


def build_dns_query(name, qid):
    header = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)  # RD flag set
    qname = b"".join(bytes([len(p)]) + p.encode() for p in name.rstrip(".").split(".")) + b"\0"
    return header + qname + struct.pack(">HH", 1, 1)  # A, IN


def udp_dns_query(server, name, timeout_s=2.0):
    """Time an A query straight to a resolver. Returns ms or None."""
    qid = random.randint(0, 0xFFFF)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout_s)
    try:
        start = time.perf_counter()
        sock.sendto(build_dns_query(name, qid), (server, 53))
        while True:
            data, _ = sock.recvfrom(4096)
            if len(data) >= 2 and struct.unpack(">H", data[:2])[0] == qid:
                return (time.perf_counter() - start) * 1000
    except OSError:
        return None
    finally:
        sock.close()


def system_dns_query(name, must_exist=True):
    """Time a lookup through the operating system's resolver. Returns ms or None.

    For random names that don't exist, "no such name" is the correct answer
    and still counts as a successful lookup; for real names it is a failure.
    """
    start = time.perf_counter()
    try:
        socket.getaddrinfo(name, 443, socket.AF_INET, socket.SOCK_STREAM)
    except socket.gaierror as exc:
        if must_exist or exc.errno not in (socket.EAI_NONAME, getattr(socket, "EAI_NODATA", -5)):
            return None
    except OSError:
        return None
    return (time.perf_counter() - start) * 1000


POPULAR_DOMAINS = ["google.com", "youtube.com", "facebook.com", "amazon.com",
                   "wikipedia.org", "netflix.com"]
UNCACHED_PARENTS = ["example.com", "wikipedia.org", "github.com"]
PUBLIC_RESOLVERS = {"Cloudflare": "1.1.1.1", "Google": "8.8.8.8", "Quad9": "9.9.9.9"}


def measure_dns():
    """Compare the system resolver with public resolvers.

    "Cached" uses popular names that a resolver almost certainly has cached;
    "uncached" uses random subdomains so the resolver must ask upstream.
    """
    uncached = ["%s.%s" % (_random_label(), random.choice(UNCACHED_PARENTS)) for _ in range(6)]
    results = {}

    def run_set(fn, names):
        return {"cached": summarize([fn(n) for n in POPULAR_DOMAINS]),
                "uncached": summarize([fn(n, False) for n in names])}

    results["System resolver"] = run_set(system_dns_query, uncached)
    for label, ip in PUBLIC_RESOLVERS.items():
        # Each resolver gets its own random names so it can't hit another's cache.
        uncached = ["%s.%s" % (_random_label(), random.choice(UNCACHED_PARENTS)) for _ in range(6)]
        r = run_set(lambda n, _exists=True, ip=ip: udp_dns_query(ip, n), uncached)
        r["server"] = ip
        results[label] = r
    return results


# --------------------------------------------------------------------------
# HTTPS connection timing (DNS / TCP / TLS / first byte)
# --------------------------------------------------------------------------

def _proxy_for(scheme="https"):
    url = os.environ.get("%s_proxy" % scheme) or os.environ.get("%s_PROXY" % scheme.upper())
    if not url:
        return None
    p = urlparse(url if "://" in url else "http://" + url)
    return p.hostname, p.port or 8080


def _ssl_context():
    return ssl.create_default_context()


def connection_timing(host, path="/"):
    """Break down an HTTPS request into its phases (milliseconds)."""
    out = {"host": host}
    try:
        t0 = time.perf_counter()
        addr = socket.getaddrinfo(host, 443, socket.AF_INET, socket.SOCK_STREAM)[0][4]
        t1 = time.perf_counter()
        out["dns_ms"] = round((t1 - t0) * 1000, 1)
        proxy = _proxy_for()
        if proxy:
            out["via_proxy"] = True
            conn = http.client.HTTPSConnection(proxy[0], proxy[1], timeout=10,
                                               context=_ssl_context())
            conn.set_tunnel(host, 443)
            t1 = time.perf_counter()
            conn.connect()
            t3 = time.perf_counter()
            out["tcp_ms"] = None
            out["tls_ms"] = round((t3 - t1) * 1000, 1)
        else:
            raw = socket.create_connection(addr, timeout=10)
            t2 = time.perf_counter()
            out["tcp_ms"] = round((t2 - t1) * 1000, 1)
            tls = _ssl_context().wrap_socket(raw, server_hostname=host)
            t3 = time.perf_counter()
            out["tls_ms"] = round((t3 - t2) * 1000, 1)
            conn = http.client.HTTPSConnection(host, timeout=10)
            conn.sock = tls
        conn.request("GET", path, headers={"User-Agent": USER_AGENT, "Accept-Encoding": "identity"})
        resp = conn.getresponse()
        t4 = time.perf_counter()
        resp.read(1024)
        conn.close()
        out["ttfb_ms"] = round((t4 - t3) * 1000, 1)
        out["total_ms"] = round((t4 - t0) * 1000, 1)
        out["status"] = resp.status
    except (OSError, http.client.HTTPException, ssl.SSLError) as exc:
        out["error"] = str(exc) or exc.__class__.__name__
    return out


# --------------------------------------------------------------------------
# Throughput (Cloudflare speed test endpoints)
# --------------------------------------------------------------------------

def _speed_connection(timeout=15):
    proxy = _proxy_for()
    if proxy:
        conn = http.client.HTTPSConnection(proxy[0], proxy[1], timeout=timeout,
                                           context=_ssl_context())
        conn.set_tunnel(SPEED_HOST, 443)
    else:
        conn = http.client.HTTPSConnection(SPEED_HOST, timeout=timeout, context=_ssl_context())
    return conn


def server_meta():
    """Where the speed test server is and who your ISP appears to be."""
    try:
        conn = _speed_connection(timeout=10)
        conn.request("GET", "/meta", headers={"User-Agent": USER_AGENT})
        resp = conn.getresponse()
        body = resp.read()
        conn.close()
        if resp.status == 200:
            import json
            data = json.loads(body)
            return {k: data.get(k) for k in ("clientIp", "asOrganization", "asn", "colo",
                                             "city", "country") if data.get(k) is not None}
    except Exception:  # noqa: BLE001 - purely informational
        pass
    return {}


class _Counter:
    def __init__(self):
        self.lock = threading.Lock()
        self.bytes = 0
        self.errors = []

    def add(self, n):
        with self.lock:
            self.bytes += n


def _download_worker(counter, deadline, chunk=64 * 1024):
    size = 1_000_000
    conn = None
    while time.perf_counter() < deadline:
        try:
            if conn is None:
                conn = _speed_connection()
            started = time.perf_counter()
            conn.request("GET", "/__down?bytes=%d" % size,
                         headers={"User-Agent": USER_AGENT, "Accept-Encoding": "identity"})
            resp = conn.getresponse()
            if resp.status != 200:
                resp.read()
                counter.errors.append("HTTP %d" % resp.status)
                time.sleep(0.5)
                continue
            while True:
                data = resp.read(chunk)
                if not data:
                    break
                counter.add(len(data))
                if time.perf_counter() >= deadline:
                    conn.close()
                    return
            # Grow requests on fast links so per-request overhead stays small.
            if time.perf_counter() - started < 1.0:
                size = min(size * 2, 100_000_000)
        except (OSError, http.client.HTTPException) as exc:
            counter.errors.append(str(exc) or exc.__class__.__name__)
            if conn:
                conn.close()
            conn = None
            time.sleep(0.5)
    if conn:
        conn.close()


def _upload_worker(counter, deadline, chunk=64 * 1024):
    payload = os.urandom(chunk)
    size = 256 * 1024
    conn = None
    while time.perf_counter() < deadline:
        try:
            if conn is None:
                conn = _speed_connection()
            started = time.perf_counter()
            conn.putrequest("POST", "/__up")
            conn.putheader("User-Agent", USER_AGENT)
            conn.putheader("Content-Type", "application/octet-stream")
            conn.putheader("Content-Length", str(size))
            conn.endheaders()
            sent = 0
            while sent < size:
                n = min(chunk, size - sent)
                conn.send(payload[:n])
                sent += n
                counter.add(n)
                if time.perf_counter() >= deadline:
                    conn.close()
                    return
            conn.getresponse().read()
            if time.perf_counter() - started < 1.0:
                size = min(size * 2, 50_000_000)
        except (OSError, http.client.HTTPException) as exc:
            counter.errors.append(str(exc) or exc.__class__.__name__)
            if conn:
                conn.close()
            conn = None
            time.sleep(0.5)
    if conn:
        conn.close()


def measure_throughput(direction, streams=4, duration=10.0, warmup=2.0, on_progress=None):
    """Measure download or upload throughput in Mbps.

    The first `warmup` seconds are excluded so TCP slow start does not drag
    the result down. Returns a dict with mbps, peak_mbps and samples.
    """
    worker = _download_worker if direction == "download" else _upload_worker
    counter = _Counter()
    start = time.perf_counter()
    deadline = start + warmup + duration
    threads = [threading.Thread(target=worker, args=(counter, deadline), daemon=True)
               for _ in range(streams)]
    for t in threads:
        t.start()

    samples = []  # Mbps per 0.5 s window after warm-up
    last_t, last_b = start, 0
    measured_from, measured_bytes = None, 0
    while time.perf_counter() < deadline:
        time.sleep(0.5)
        now = time.perf_counter()
        b = counter.bytes
        rate = (b - last_b) * 8 / (now - last_t) / 1e6
        if now - start >= warmup:
            if measured_from is None:
                measured_from, measured_bytes = now, b
            else:
                samples.append(rate)
        if on_progress:
            on_progress(rate, now - start, warmup + duration)
        last_t, last_b = now, b
    end_t, end_b = time.perf_counter(), counter.bytes
    for t in threads:
        t.join(timeout=5)

    unique_errors = list(dict.fromkeys(counter.errors))
    result = {"direction": direction, "streams": streams, "bytes": counter.bytes,
              "errors": unique_errors[:3]}
    if measured_from is not None and end_t > measured_from:
        result["mbps"] = round((end_b - measured_bytes) * 8 / (end_t - measured_from) / 1e6, 2)
    else:
        result["mbps"] = round(counter.bytes * 8 / max(end_t - start, 1e-6) / 1e6, 2)
    result["peak_mbps"] = round(max(samples), 2) if samples else result["mbps"]
    if len(samples) > 2:
        mean = statistics.mean(samples)
        result["stability_pct"] = round(100 * (1 - statistics.pstdev(samples) / mean), 1) if mean else 0
    return result


# --------------------------------------------------------------------------
# Traceroute
# --------------------------------------------------------------------------

_HOP_LINE = re.compile(r"^\s*(\d+)\s+(.*)$")
_IP = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
_MS = re.compile(r"(<?\d+(?:\.\d+)?)\s*ms")


def parse_traceroute(text):
    hops = []
    for line in (text or "").splitlines():
        m = _HOP_LINE.match(line)
        if not m:
            continue
        rest = m.group(2)
        times = [float(t.lstrip("<")) for t in _MS.findall(rest)]
        ips = _IP.findall(rest)
        hops.append({"hop": int(m.group(1)),
                     "ip": ips[-1] if ips else None,
                     "rtt_ms": round(min(times), 2) if times else None})
    return hops


def traceroute(host="1.1.1.1", max_hops=20):
    if system.IS_WINDOWS:
        cmd = ["tracert", "-d", "-h", str(max_hops), "-w", "1000", host]
    else:
        cmd = ["traceroute", "-n", "-q", "3", "-w", "1", "-m", str(max_hops), host]
    text = system.run(cmd, timeout=max_hops * 7 + 10)
    if text is None:
        return None
    return parse_traceroute(text)
