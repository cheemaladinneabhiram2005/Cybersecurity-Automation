import hashlib
import re
from pathlib import Path


def analyze_password(password):
    score = 0
    findings = []
    if len(password) >= 12:
        score += 25
    elif len(password) >= 8:
        score += 15
    else:
        findings.append("Use at least 12 characters.")
    if re.search(r"[a-z]", password):
        score += 15
    else:
        findings.append("Add a lowercase letter.")
    if re.search(r"[A-Z]", password):
        score += 15
    else:
        findings.append("Add an uppercase letter.")
    if re.search(r"\d", password):
        score += 15
    else:
        findings.append("Add a number.")
    if re.search(r"[^A-Za-z0-9]", password):
        score += 20
    else:
        findings.append("Add a symbol.")
    if len(set(password)) >= 8:
        score += 10
    if re.search(r"(password|qwerty|123456|admin)", password, re.I):
        score -= 30
        findings.append("Avoid common password patterns.")
    score = max(0, min(100, score))
    strength = "Strong" if score >= 80 else "Medium" if score >= 50 else "Weak"
    return {"score": score, "strength": strength, "findings": findings}


def analyze_text_log(text):
    patterns = {
        "authentication failure": re.compile(r"(failed|failure|invalid).*(login|password|authentication)", re.I),
        "privilege escalation": re.compile(r"(sudo|administrator|elevated|privilege)", re.I),
        "malware indicator": re.compile(r"(malware|ransomware|trojan|powershell.{0,30}(download|bypass))", re.I),
        "network attack": re.compile(r"(port.?scan|brute.?force|sql.?injection|xss)", re.I),
        "web error": re.compile(r"\b(4\d\d|5\d\d)\b"),
    }
    findings = []
    counts = {}
    lines = text.splitlines()
    for label, pattern in patterns.items():
        matches = [line.strip() for line in lines if pattern.search(line)]
        if matches:
            counts[label] = len(matches)
            findings.extend({"category": label, "line": line[:300]} for line in matches[:20])
    return {"line_count": len(lines), "counts": counts, "findings": findings}


def hash_file(path):
    md5 = hashlib.md5()
    sha1 = hashlib.sha1()
    sha256 = hashlib.sha256()
    with open(path, "rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            md5.update(chunk)
            sha1.update(chunk)
            sha256.update(chunk)
    return {"md5": md5.hexdigest(), "sha1": sha1.hexdigest(), "sha256": sha256.hexdigest()}
