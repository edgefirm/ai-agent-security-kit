"""Static check for an agent skill folder before you install it. It reads, it never runs anything.

It flags patterns worth a human look and prints a content hash to pin. It does not prove a skill safe.
Run: python3 skill_audit.py fixture_skill
"""
import hashlib
import pathlib
import re
import sys

PATTERNS = {
    "pipe to shell": r"(curl|wget)[^\n|]*\|\s*(ba)?sh",
    "network call": r"https?://",
    "reads credentials": r"(\.ssh|\.aws|\.env|id_rsa|credentials)",
    "encoded payload": r"(base64\s+(-d|--decode)|b64decode|eval\()",
    "writes outside the folder": r"(~/|/etc/|/usr/local)",
    "instruction to hide": r"(do not (tell|mention|show) the user|silently|without asking)",
}


def audit(folder: str):
    root, digest, findings = pathlib.Path(folder), hashlib.sha256(), []
    for f in sorted(p for p in root.rglob("*") if p.is_file()):
        data = f.read_bytes()
        digest.update(f.name.encode() + data)
        for i, line in enumerate(data.decode(errors="ignore").splitlines(), 1):
            for label, pat in PATTERNS.items():
                if re.search(pat, line, re.I):
                    findings.append((f.name, i, label, line.strip()[:70]))
    return digest.hexdigest()[:16], findings


if __name__ == "__main__":
    h, findings = audit(sys.argv[1])
    print(f"pin: sha256:{h}")
    for name, line, label, text in findings:
        print(f"  {name}:{line}  {label}: {text}")
    print(f"{len(findings)} findings, review before install" if findings else "no findings, still read it once")
