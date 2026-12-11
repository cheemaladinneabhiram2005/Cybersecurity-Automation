import ipaddress
import re
import shutil
import subprocess


def validate_nmap_target(target):
    target = target.strip()
    if re.fullmatch(r"[A-Za-z0-9.-]+", target) is None:
        raise ValueError("Target must be a hostname or IP address.")
    try:
        address = ipaddress.ip_address(target)
    except ValueError:
        if len(target) > 253:
            raise ValueError("Hostname is too long.")
        return target
    if not address.is_private and not address.is_loopback:
        raise ValueError("Only private or loopback targets are allowed.")
    return target


def run_nmap(target, scan_type="quick"):
    target = validate_nmap_target(target)
    executable = shutil.which("nmap")
    if not executable:
        return {"available": False, "output": "Nmap is not installed on this system.", "findings": []}

    profiles = {
        "quick": ["-sT", "-T4", "-F"],
        "ports": ["-sT", "-T3", "-p", "21,22,23,25,53,80,110,139,143,443,445,3389,8080"],
        "service": ["-sV", "-T3", "-p", "22,80,443,445,3389"],
    }
    arguments = profiles.get(scan_type, profiles["quick"])
    process = subprocess.run(
        [executable, *arguments, target],
        capture_output=True,
        text=True,
        timeout=90,
        check=False,
    )
    output = (process.stdout + "\n" + process.stderr).strip()
    findings = [
        line.strip() for line in output.splitlines()
        if re.search(r"\d+/tcp\s+(open|filtered)", line, re.I)
    ]
    return {"available": True, "output": output, "findings": findings}
