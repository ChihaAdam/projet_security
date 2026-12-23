import argparse
from profiler import profile
from firewall_manager import generate
from drift_detector import detect

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("phase", choices=["profile", "firewall", "detect"])
    ap.add_argument("--group", required=True)
    ap.add_argument("--names", required=True, help="NOM1_NOM2")
    ap.add_argument("--block", action="store_true")
    a = ap.parse_args()
    prefix = f"FSS_LSI3_{a.group}_{a.names}"

    if a.phase == "profile":
        profile(a.group)
    elif a.phase == "firewall":
        generate(prefix)
    else:
        detect(prefix, block=a.block)