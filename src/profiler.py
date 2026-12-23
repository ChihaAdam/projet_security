import json, threading, time
from datetime import datetime
from pathlib import Path
import psutil
from scapy.all import AsyncSniffer, IP, TCP, conf, wrpcapng

conf.use_pcap = True

def iso(t):
    return datetime.fromtimestamp(float(t)).astimezone().isoformat()

def bpf(group):
    n = int(group[1:])
    return f"tcp port {8000 + n} or tcp port {8100 + n}"

def poll(cache, stop):
    procs = {}
    while not stop.is_set():
        for c in psutil.net_connections("tcp4"):
            if not (c.raddr and c.pid):
                continue
            if c.pid not in procs:
                try:
                    p = psutil.Process(c.pid)
                    ours = any("target_app.py" in arg for arg in p.cmdline())
                    procs[c.pid] = (p.name(), p.exe()) if ours else None
                except psutil.Error:
                    continue
            if procs[c.pid]:
                cache[(c.laddr.port, c.raddr.port)] = procs[c.pid]

def profile(group, duration=30):
    cache, stop = {}, threading.Event()
    threading.Thread(target=poll, args=(cache, stop), daemon=True).start()
    sniffer = AsyncSniffer(iface=conf.loopback_name, filter=bpf(group))
    sniffer.start()
    print("Run target_app.py --mode normal now")
    time.sleep(duration)
    packets = sniffer.stop()
    stop.set()

    flows = {}
    for p in packets:
        if IP in p and TCP in p and p[TCP].flags & 0x12 == 0x02:
            key = (p[IP].src, p[IP].dst, p[TCP].dport)
            name, exe = cache.get((p[TCP].sport, p[TCP].dport), (None, None))
            f = flows.setdefault(key, {"protocol": "TCP", "src_ip": key[0],
                    "dst_ip": key[1], "remote_port": key[2],
                    "process": name, "exe": exe, "first_seen": iso(p.time)})
            if name:
                f.update(process=name, exe=exe)

    if not flows or any(f["process"] is None for f in flows.values()):
        raise SystemExit("Flow or process not captured: run again with more requests")

    Path("outputs").mkdir(exist_ok=True)
    wrpcapng("proofs/capture_normal.pcapng", packets)
    data = {"group": group, "timestamp": iso(time.time()), "flows": list(flows.values())}
    Path("proofs/baseline.json").write_text(json.dumps(data, indent=2), encoding="utf-8")