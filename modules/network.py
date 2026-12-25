"""Network threat detection: IP/domain/port reputation via real VirusTotal +
local heuristics. PCAP upload parsed passively (no active scanning of
unauthorized systems — only user-supplied indicators and capture files)."""
import ipaddress
import re
import struct
from utils.risk import build_result
from utils import virustotal as vt

RISKY_PORTS = {21: "FTP (cleartext)", 23: "Telnet (cleartext)", 445: "SMB (ransomware spread)",
    3389: "RDP (brute-force target)", 5900: "VNC", 1433: "MSSQL", 3306: "MySQL",
    6379: "Redis", 27017: "MongoDB", 22: "SSH (watch brute force)", 25: "SMTP open relay risk"}
PRIVATE_RE = re.compile(r"^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)")

def is_ip(s: str) -> bool:
    try:
        ipaddress.ip_address(s.strip()); return True
    except ValueError:
        return False

def analyze_target(target: str, port: int | None = None) -> dict:
    t = (target or "").strip().lower().rstrip(".")
    score, reasons, det = 0, [], {"target": t, "port": port}
    if not t:
        return build_result(0, ["Empty input — provide an IP, domain or URL."])
    if is_ip(t):
        det["type"] = "ip"
        try:
            ip = ipaddress.ip_address(t)
            if ip.is_private:
                score += 5; reasons.append("Private/RFC1918 address (internal scope only).")
            if ip.is_multicast or ip.is_reserved:
                score += 10; reasons.append("Multicast/reserved address — unusual as a peer.")
        except Exception:
            pass
        v = vt.vt_get_ip_report(t)
        det["virustotal"] = v
        if v.get("configured") and v.get("found"):
            mal, susp = v.get("malicious", 0), v.get("suspicious", 0)
            det.update({"vt_malicious": mal, "vt_suspicious": susp})
            if mal >= 10:
                score += 70; reasons.append(f"VirusTotal: {mal} engines flag IP MALICIOUS (real verdict).")
            elif mal >= 3:
                score += 50; reasons.append(f"VirusTotal: {mal} engines flag IP malicious (real verdict).")
            elif mal >= 1:
                score += 30; reasons.append(f"VirusTotal: {mal} engine(s) flag IP malicious (real verdict).")
            elif susp >= 2:
                score += 18; reasons.append(f"VirusTotal: {susp} engines suspicious.")
            else:
                reasons.append("VirusTotal knows this IP; 0 malicious detections (real verdict).")
            if v.get("reputation", 0) < -20:
                score += 15; reasons.append(f"Negative VT reputation ({v.get('reputation')}).")
        elif v.get("configured"):
            reasons.append("IP unknown to VirusTotal — heuristic assessment only.")
        else:
            reasons.append("VirusTotal not configured — heuristic assessment only.")
    else:
        det["type"] = "domain"
        if not re.match(r"^(?=.{1,253}$)[a-z0-9]([a-z0-9\-\.]*[a-z0-9])?$", t):
            score += 10; reasons.append("Malformed domain syntax.")
        if t.count(".") >= 3 or len(t) > 40:
            score += 10; reasons.append("Deep/long domain (possible DGA or typosquat chain).")
        if "xn--" in t:
            score += 20; reasons.append("Punycode IDN homograph risk.")
        if re.match(r"^[a-z0-9\-]{16,}\.[a-z]{2,}$", t):
            score += 12; reasons.append("High-entropy label — possible DGA domain.")
        v = vt.vt_get_domain_report(t)
        det["virustotal"] = v
        if v.get("configured") and v.get("found"):
            mal, susp = v.get("malicious", 0), v.get("suspicious", 0)
            det.update({"vt_malicious": mal, "vt_suspicious": susp})
            if mal >= 5:
                score += 65; reasons.append(f"VirusTotal: {mal} engines flag domain MALICIOUS (real verdict).")
            elif mal >= 1:
                score += 35; reasons.append(f"VirusTotal: {mal} engine(s) flag domain malicious (real verdict).")
            elif susp >= 2:
                score += 18; reasons.append(f"VirusTotal: {susp} engines suspicious.")
            else:
                reasons.append("VirusTotal knows this domain; 0 malicious detections (real verdict).")
        elif v.get("configured"):
            reasons.append("Domain unknown to VirusTotal — heuristic assessment only.")
        else:
            reasons.append("VirusTotal not configured — heuristic assessment only.")
    if port:
        det["port_service"] = RISKY_PORTS.get(port, "")
        if port in RISKY_PORTS:
            score += 15; reasons.append(f"Port {port} ({RISKY_PORTS[port]}) is commonly abused — expose with care.")
        elif port > 49151:
            score += 5; reasons.append(f"Ephemeral/high port {port}.")
        else:
            reasons.append(f"Port {port} has no special abuse reputation in local list.")
    if score == 0:
        reasons.append("No threat indicators for this target.")
    return build_result(score, reasons, det)

def parse_pcap_summary(path: str, max_packets: int = 2000) -> dict:
    """Lightweight passive PCAP reader (global header + per-packet IP/src/dst).
    Supports libpcap classic (magic d4 c3 b2 a1 / a1 b2 c3 d4) and pcapng minimal skip.
    Never sends traffic; only reads the uploaded capture."""
    score, reasons, det = 0, [], {}
    try:
        with open(path, "rb") as f:
            magic = f.read(4)
        if magic == b"\xd4\xc3\xb2\xa1":
            endian = "<"
        elif magic == b"\xa1\xb2\xc3\xd4":
            endian = ">"
        elif magic == b"\x0a\x0d\x0d\x0a":
            return build_result(15, ["pcapng format: full dissection needs scapy; showing file-level summary only."],
                                {"format": "pcapng", "note": "Install scapy for deep pcapng parsing."})
        else:
            return build_result(5, ["Unrecognized capture format — not a classic libpcap file."],
                                {"magic": magic.hex()})
        import collections
        srcs = collections.Counter(); dsts = collections.Counter(); ports = collections.Counter()
        pkts = 0
        with open(path, "rb") as f:
            f.read(24)  # global header
            while pkts < max_packets:
                ph = f.read(16)
                if len(ph) < 16:
                    break
                ts_s, ts_u, caplen, _ = struct.unpack(endian + "IIII", ph)
                pkt = f.read(caplen)
                if len(pkt) < 14:
                    break
                eth = struct.unpack("!6s6sH", pkt[:14])[2]
                off = 14
                if eth == 0x8100:  # vlan
                    off = 18
                    eth = struct.unpack("!H", pkt[16:18])[0]
                if eth != 0x0800 or len(pkt) < off + 20:
                    pkts += 1; continue
                ihl = (pkt[off] & 0x0F) * 4
                proto = pkt[off + 9]
                s = ".".join(str(b) for b in pkt[off+12:off+16])
                d = ".".join(str(b) for b in pkt[off+16:off+20])
                srcs[s] += 1; dsts[d] += 1
                if proto in (6, 17) and len(pkt) >= off + ihl + 4:
                    sp = struct.unpack("!H", pkt[off+ihl:off+ihl+2])[0]
                    dp = struct.unpack("!H", pkt[off+ihl+2:off+ihl+4])[0]
                    ports[dp] += 1
                pkts += 1
        det = {"packets_parsed": pkts, "top_sources": srcs.most_common(5),
               "top_destinations": dsts.most_common(5), "top_dst_ports": ports.most_common(10)}
        if pkts == 0:
            reasons.append("No packets parsed from capture.")
        else:
            reasons.append(f"Parsed {pkts} packets passively (no traffic sent).")
        for p, c in ports.most_common(10):
            if p in RISKY_PORTS and c >= 3:
                score += 12; reasons.append(f"Repeated traffic to risky port {p} ({RISKY_PORTS[p]}): {c} packets.")
        # port-scan hint: one src -> many dst ports
        if len(ports) >= 15:
            score += 20; reasons.append(f"Many distinct destination ports ({len(ports)}) — possible scan pattern in capture.")
        # external exposure: non-private destinations
        ext = [ip for ip in dsts if not PRIVATE_RE.match(ip)]
        if ext:
            det["external_destinations"] = ext[:10]
            score += 5; reasons.append(f"{len(ext)} external destination(s) observed.")
        if score == 0:
            reasons.append("No suspicious patterns in capture summary.")
        return build_result(score, reasons, det)
    except Exception as e:
        return build_result(0, [f"PCAP parse error: {e}"])
