import json, subprocess
from pathlib import Path
from scapy.all import sniff, IP, TCP, conf, wrpcapng
from profiler import iso, bpf
from firewall_manager import rule

def detect(prefix, duration=30, block=False):
    base = json.loads(Path("proofs/baseline.json").read_text(encoding="utf-8"))
    allowed = {(f["dst_ip"], f["remote_port"]) for f in base["flows"]}
    seen = set()

    def handle(p):
        if not (IP in p and TCP in p and p[TCP].flags & 0x12 == 0x02):
            return
        dst, port = p[IP].dst, p[TCP].dport
        if (dst, port) in allowed or (dst, port) in seen:
            return
        seen.add((dst, port))
        msg = f"{iso(p.time)} ALERT unexpected TCP {p[IP].src} -> {dst}:{port}"
        print(msg)
        with open("proofs/alerts.log", "a", encoding="utf-8") as log:
            log.write(msg + "\n")
        if block and input(f"Block port {port}? [y/N] ").lower() == "y":
            subprocess.run(["powershell", "-NoProfile", "-Command",
                            rule(f"{prefix}_Block_{port}", "Block", port)], check=True)

    packets = sniff(iface=conf.loopback_name, filter=bpf(base["group"]), prn=handle,
                    timeout=duration, store=True)
    wrpcapng("proofs/capture_drift.pcapng", packets)