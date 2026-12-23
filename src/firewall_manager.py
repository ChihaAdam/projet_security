import json
from pathlib import Path

def rule(name, action, port, exe=None):
    line = (f"New-NetFirewallRule -DisplayName '{name}' -Direction Outbound "
            f"-Action {action} -Protocol TCP -RemotePort {port}")
    if exe:
        line += " -Program '" + exe.replace("'", "''") + "'"
    return line

def generate(prefix):
    base = json.loads(Path("proofs/baseline.json").read_text(encoding="utf-8"))
    lines = [rule(f"{prefix}_Allow_{f['remote_port']}", "Allow",
                  f["remote_port"], f["exe"]) for f in base["flows"]]
    Path("proofs/apply_rules.ps1").write_text(
        "#Requires -RunAsAdministrator\nGet-NetFirewallProfile\n" + "\n".join(lines) + "\n",
        encoding="utf-8-sig")
    Path("proofs/rollback_rules.ps1").write_text(
        "#Requires -RunAsAdministrator\n"
        f"Remove-NetFirewallRule -DisplayName '{prefix}*'\n", encoding="utf-8-sig")