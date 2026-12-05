"""Operating-system helpers: run commands, find the default gateway, and read
link information (Wi-Fi signal, negotiated Ethernet speed).

Everything here is best effort. Each function returns None (or an empty
result) when the information is not available rather than raising.
"""

import ipaddress
import os
import platform
import re
import shutil
import socket
import struct
import subprocess

SYSTEM = platform.system()  # "Linux", "Darwin", "Windows"
IS_WINDOWS = SYSTEM == "Windows"
IS_MAC = SYSTEM == "Darwin"
IS_LINUX = SYSTEM == "Linux"


def run(cmd, timeout=20):
    """Run a command and return its stdout as text, or None on failure."""
    if not shutil.which(cmd[0]):
        return None
    try:
        proc = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=timeout,
            # Windows tools print in the console code page; be forgiving.
            encoding="utf-8",
            errors="replace",
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return proc.stdout


def is_private(ip):
    """True for RFC1918, CGNAT (100.64/10), link-local and loopback addresses."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if addr.version == 4 and addr in ipaddress.ip_network("100.64.0.0/10"):
        return True
    return addr.is_private or addr.is_link_local or addr.is_loopback


def local_ip():
    """The local address used for outbound traffic (no packets are sent)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("1.1.1.1", 53))
        return s.getsockname()[0]
    except OSError:
        return None
    finally:
        s.close()


# --------------------------------------------------------------------------
# Default gateway
# --------------------------------------------------------------------------

def parse_linux_ip_route(text):
    m = re.search(r"default via (\S+)(?:.*?\bdev (\S+))?", text or "")
    return (m.group(1), m.group(2)) if m else (None, None)


def parse_proc_net_route(text):
    for line in (text or "").splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 3 and parts[1] == "00000000":
            gw = socket.inet_ntoa(struct.pack("<L", int(parts[2], 16)))
            return gw, parts[0]
    return None, None


def parse_mac_route(text):
    gw = re.search(r"gateway:\s*(\S+)", text or "")
    iface = re.search(r"interface:\s*(\S+)", text or "")
    return (gw.group(1) if gw else None, iface.group(1) if iface else None)


def parse_windows_route(text):
    """Parse `route print -4` and return the lowest-metric default route."""
    best = None
    for line in (text or "").splitlines():
        parts = line.split()
        if len(parts) >= 5 and parts[0] == "0.0.0.0" and parts[1] == "0.0.0.0":
            gw, iface_ip, metric = parts[2], parts[3], parts[4]
            try:
                ipaddress.ip_address(gw)
                metric = int(metric)
            except ValueError:
                continue
            if best is None or metric < best[2]:
                best = (gw, iface_ip, metric)
    return (best[0], best[1]) if best else (None, None)


def default_gateway():
    """Return (gateway_ip, interface_name_or_ip)."""
    if IS_LINUX:
        gw, iface = parse_linux_ip_route(run(["ip", "route", "show", "default"]))
        if gw:
            return gw, iface
        try:
            with open("/proc/net/route") as fh:
                return parse_proc_net_route(fh.read())
        except OSError:
            return None, None
    if IS_MAC:
        return parse_mac_route(run(["route", "-n", "get", "default"]))
    if IS_WINDOWS:
        return parse_windows_route(run(["route", "print", "-4"]))
    return None, None


# --------------------------------------------------------------------------
# Link information
# --------------------------------------------------------------------------

def parse_iw_link(text):
    info = {}
    if not text or "Not connected" in text:
        return info
    m = re.search(r"SSID:\s*(.+)", text)
    if m:
        info["ssid"] = m.group(1).strip()
    m = re.search(r"freq:\s*([\d.]+)", text)
    if m:
        info["frequency_mhz"] = float(m.group(1))
    m = re.search(r"signal:\s*(-?\d+)\s*dBm", text)
    if m:
        info["signal_dbm"] = int(m.group(1))
    m = re.search(r"tx bitrate:\s*([\d.]+)\s*MBit/s", text)
    if m:
        info["tx_rate_mbps"] = float(m.group(1))
    m = re.search(r"rx bitrate:\s*([\d.]+)\s*MBit/s", text)
    if m:
        info["rx_rate_mbps"] = float(m.group(1))
    return info


def parse_netsh_wlan(text):
    """Parse `netsh wlan show interfaces` (English output)."""
    info = {}
    if not text:
        return info
    fields = {}
    for line in text.splitlines():
        if ":" in line:
            key, _, value = line.partition(":")
            fields.setdefault(key.strip().lower(), value.strip())
    if not fields.get("state", "").lower().startswith("connected"):
        return info
    if "ssid" in fields:
        info["ssid"] = fields["ssid"]
    m = re.match(r"(\d+)\s*%", fields.get("signal", ""))
    if m:
        pct = int(m.group(1))
        info["signal_percent"] = pct
        # Windows maps roughly linearly: 0% = -100 dBm, 100% = -50 dBm.
        info["signal_dbm"] = int(pct / 2 - 100)
    for key, name in (("receive rate (mbps)", "rx_rate_mbps"),
                      ("transmit rate (mbps)", "tx_rate_mbps")):
        try:
            info[name] = float(fields[key])
        except (KeyError, ValueError):
            pass
    if "radio type" in fields:
        info["radio"] = fields["radio type"]
    if fields.get("channel", "").isdigit():
        ch = int(fields["channel"])
        info["channel"] = ch
        info["frequency_mhz"] = 2437.0 if ch <= 14 else 5500.0
    if fields.get("band"):
        info["band"] = fields["band"]
    return info


def parse_system_profiler_wifi(text):
    """Parse the 'Current Network Information' block of
    `system_profiler SPAirPortDataType` on macOS."""
    info = {}
    if not text or "Current Network Information" not in text:
        return info
    block = text.split("Current Network Information:", 1)[1]
    m = re.search(r"^\s*(.+?):\s*$", block, re.M)
    if m:
        info["ssid"] = m.group(1).strip()
    m = re.search(r"Signal / Noise:\s*(-?\d+)\s*dBm\s*/\s*(-?\d+)\s*dBm", block)
    if m:
        info["signal_dbm"] = int(m.group(1))
        info["noise_dbm"] = int(m.group(2))
    m = re.search(r"Transmit Rate:\s*(\d+)", block)
    if m:
        info["tx_rate_mbps"] = float(m.group(1))
    m = re.search(r"Channel:\s*(\d+)\s*\(([^)]*)\)", block)
    if m:
        info["channel"] = int(m.group(1))
        band = m.group(2)
        info["band"] = band
        info["frequency_mhz"] = 2437.0 if "2GHz" in band else (
            5955.0 if "6GHz" in band else 5500.0)
    m = re.search(r"PHY Mode:\s*(\S+)", block)
    if m:
        info["radio"] = m.group(1)
    return info


def parse_mac_ifconfig_media(text):
    m = re.search(r"media:.*?\((\d+)base", text or "")
    if m:
        return float(m.group(1))
    m = re.search(r"media:.*?(\d+)Gbase", text or "")
    return float(m.group(1)) * 1000 if m else None


def mac_hardware_port(iface):
    text = run(["networksetup", "-listallhardwareports"]) or ""
    for block in text.split("\n\n"):
        if re.search(r"Device:\s*%s\b" % re.escape(iface or ""), block):
            m = re.search(r"Hardware Port:\s*(.+)", block)
            return m.group(1).strip() if m else None
    return None


def link_info(iface):
    """Describe the link used for the default route.

    Returns a dict with at least "type" ("wifi", "ethernet" or "unknown"),
    and where available: signal_dbm, tx_rate_mbps, rx_rate_mbps,
    frequency_mhz, ssid, speed_mbps (Ethernet negotiated speed).
    """
    info = {"type": "unknown", "interface": iface}

    if IS_LINUX and iface:
        if os.path.isdir("/sys/class/net/%s/wireless" % iface) or iface.startswith("wl"):
            info["type"] = "wifi"
            info.update(parse_iw_link(run(["iw", "dev", iface, "link"])))
        else:
            try:
                with open("/sys/class/net/%s/speed" % iface) as fh:
                    speed = int(fh.read().strip())
                if speed > 0:
                    info["speed_mbps"] = float(speed)
                if os.path.exists("/sys/class/net/%s/device" % iface):
                    info["type"] = "ethernet"
            except (OSError, ValueError):
                pass

    elif IS_MAC and iface:
        port = mac_hardware_port(iface) or ""
        if "Wi-Fi" in port or "AirPort" in port:
            info["type"] = "wifi"
            info.update(parse_system_profiler_wifi(
                run(["system_profiler", "SPAirPortDataType"], timeout=30)))
        else:
            if port:
                info["type"] = "ethernet"
            speed = parse_mac_ifconfig_media(run(["ifconfig", iface]))
            if speed:
                info["speed_mbps"] = speed

    elif IS_WINDOWS:
        wifi = parse_netsh_wlan(run(["netsh", "wlan", "show", "interfaces"]))
        if wifi:
            info["type"] = "wifi"
            info.update(wifi)
        else:
            text = run(["powershell", "-NoProfile", "-Command",
                        "Get-NetAdapter -Physical | Where-Object Status -eq 'Up' | "
                        "ForEach-Object { $_.LinkSpeed }"], timeout=30)
            m = re.search(r"([\d.]+)\s*(G|M)bps", text or "")
            if m:
                info["type"] = "ethernet"
                mult = 1000.0 if m.group(2) == "G" else 1.0
                info["speed_mbps"] = float(m.group(1)) * mult

    if info["type"] == "wifi" and "frequency_mhz" in info and "band" not in info:
        f = info["frequency_mhz"]
        info["band"] = "2.4 GHz" if f < 3000 else ("6 GHz" if f > 5925 else "5 GHz")
    return info
