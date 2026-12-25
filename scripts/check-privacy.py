#!/usr/bin/env python3
"""
RouterCtl Privacy & Secret Auditor.

Generic zero-PII static scanner for repository working trees and Git history:
  - Forbidden runtime/secret filenames & extensions
  - Private keys, certificates, and password hashes
  - VPN / proxy / tunnel URIs with live payloads
  - OS user home paths (Windows / macOS / Linux)
  - Hardcoded non-documentation MAC addresses
  - Hardcoded non-documentation / non-gateway IPv4 addresses
  - API tokens, secret assignments, and high-entropy hex blobs
  - PNG metadata chunks (tEXt / iTXt / zTXt / eXIf)
  - Optional external denylist via --extra-patterns-file (kept outside repo)
"""

import argparse
import ipaddress
import json
import os
import re
import struct
import subprocess
import sys
from pathlib import Path
from typing import Dict, List, Optional, Pattern, Tuple

SKIP_DIRS = {
    ".git",
    "node_modules",
    ".venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
}

SKIP_REL_DIRS = {
    "frontend/dist",
}

BINARY_EXTS = {
    ".woff", ".woff2", ".ttf", ".otf", ".eot",
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp",
    ".gz", ".zip", ".tar", ".xz", ".7z", ".pdf", ".ucb",
}

FORBIDDEN_FILENAMES = {
    "auth.json",
    "clash.secret",
    "config.json",
    "servers.json",
    "devices.json",
    "state.json",
    "exit.conf",
    "exit-full.conf",
    "channel.key",
    ".htpasswd",
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
    ".env",
    ".env.local",
    ".env.production",
    ".env.development",
    "exit-cookies.json",
    "signin-state",
}

FORBIDDEN_NAME_PREFIXES = (".env.", "secrets.")

FORBIDDEN_EXTS = {".pem", ".key", ".p12", ".pfx", ".secret", ".enc", ".jks"}
FORBIDDEN_DIR_NAMES = {"acme", "cookies"}

ALLOWED_EXACT_IPV4 = {
    "0.0.0.0",
    "127.0.0.0",
    "127.0.0.1",
    "10.0.0.0",
    "10.0.0.1",
    "100.64.0.0",
    "169.254.0.0",
    "172.16.0.0",
    "192.168.0.0",
    "192.168.0.1",
    "192.168.1.0",
    "192.168.1.1",
    "192.168.1.255",
    "224.0.0.0",
    "240.0.0.0",
    "255.255.255.0",
    "255.255.255.255",
    # Public DNS resolvers
    "1.1.1.1",
    "1.0.0.1",
    "8.8.8.8",
    "8.8.4.4",
    "9.9.9.9",
    "77.88.8.8",
}

ALLOWED_NETS_IPV4 = [
    # RFC 5737 documentation ranges
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    # Official Telegram DC IP ranges (protocol constants)
    ipaddress.ip_network("91.105.192.0/23"),
    ipaddress.ip_network("91.108.4.0/22"),
    ipaddress.ip_network("91.108.8.0/22"),
    ipaddress.ip_network("91.108.12.0/22"),
    ipaddress.ip_network("91.108.16.0/22"),
    ipaddress.ip_network("91.108.20.0/22"),
    ipaddress.ip_network("91.108.56.0/22"),
    ipaddress.ip_network("95.161.76.100/32"),
    ipaddress.ip_network("149.154.160.0/20"),
    ipaddress.ip_network("185.76.151.0/24"),
    # Official Discord Voice CIDR (protocol constant)
    ipaddress.ip_network("66.22.192.0/18"),
]

ALLOWED_MAC_EXACT = {
    "00:00:00:00:00:00",
    "ff:ff:ff:ff:ff:ff",
    "aa:bb:cc:dd:ee:ff",
    "11:22:33:44:55:66",
    "00:11:22:33:44:55",
}

ALLOWED_MAC_PREFIXES = (
    "01:00:5e:",       # IPv4 multicast MAC
    "00:00:5e:00:53:", # RFC 7042 documentation OUI
    "02:00:00:00:00:", # Locally administered documentation MAC
    "de:ad:be:ef:",    # Test sentinel
)

PLACEHOLDER_USERS = {
    "user", "username", "yourname", "your-user", "your_user",
    "example", "runner", "admin", "root", "ubuntu", "ci", "name",
}

# Build sensitive header patterns dynamically to keep scanner self-clean
PEM_KEY_RX = re.compile(
    r"-----" + r"BEGIN\s+[A-Z0-9 ]*(PRIVATE KEY|CERTIFICATE|RSA|EC|DSA|OPENSSH)" + r"-----"
)
CRYPT_HASH_RX = re.compile(
    r"(?:"
    r"\$6\$(?:rounds=\d+\$)?[./0-9A-Za-z]{8,16}\$[./0-9A-Za-z]{86}"
    r"|\$5\$(?:rounds=\d+\$)?[./0-9A-Za-z]{8,16}\$[./0-9A-Za-z]{43}"
    r"|\$apr1\$[./0-9A-Za-z]{1,8}\$[./0-9A-Za-z]{22}"
    r"|\$2[aby]\$\d{2}\$[./0-9A-Za-z]{53}"
    r")"
)

# User home paths (supports single-backslash, JSON/JS/Python double-backslash, and forward-slash Windows paths)
WIN_USER_PATH_RX = re.compile(r"(?<![A-Za-z0-9_])[A-Za-z]:(?:\\{1,2}|/)Users(?:\\{1,2}|/)([^\\/\s\"'`<>]+)")
UNIX_USER_PATH_RX = re.compile(r"(?<![A-Za-z0-9_])/(?:Users|home)/([A-Za-z0-9._-]+)(?=/|\b)")

# Network indicators
IPV4_RX = re.compile(r"(?<![0-9A-Za-z_.-])(\d{1,3}(?:\.\d{1,3}){3})(?![0-9A-Za-z_.-])")
UA_VERSION_PREFIX_RX = re.compile(
    r"(?:Chrome|Firefox|Safari|Edge|Edg|Version|AppleWebKit|Mozilla|Android|Windows NT|Opera|OPR|rv)[/: ]*$",
    re.IGNORECASE,
)
PRIVACY_ALLOW_TEST_IP_RX = re.compile(r"(?://|#)\s*privacy-allow:\s*test-ip\b")
MAC_RX = re.compile(r"(?<![0-9a-fA-F:])([0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5})(?![0-9a-fA-F:])")

# Tunnel / proxy URIs with real payloads (skip code regexes, quotes, placeholders)
URI_SCHEMES = (
    "vless", "vmess", "trojan", "hysteria2", "hy2", "ss", "ssr", "openflux",
)
TUNNEL_URI_RX = re.compile(
    r"\b(" + "|".join(URI_SCHEMES) + r")://([^\s\"'`<>)\]}]{6,})",
    re.IGNORECASE,
)
TG_PROXY_URI_RX = re.compile(
    r"\btg://proxy\?[^\s\"'`<>)\]}]*secret=([0-9a-fA-F]{32,})",
    re.IGNORECASE,
)

# API keys & secret assignments
API_TOKEN_PATTERNS = [
    ("GITHUB_TOKEN", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("GITHUB_PAT", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("AWS_ACCESS_KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GOOGLE_API_KEY", re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b")),
    ("SLACK_TOKEN", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{16,}\b")),
    ("OPENAI_OR_ANTHROPIC_KEY", re.compile(r"\bsk-(?:proj-|ant-)[A-Za-z0-9_-]{20,}\b")),
]

SECRET_ASSIGN_RX = re.compile(
    r"""(?i)["']?(?:tgws_secret|default_hwid|clash_secret|api_key|apikey|private_key|auth_token|access_token|password|passwd)["']?\s*[:=]\s*["']([^"'\s]{16,})["']"""
)

HEX32_RX = re.compile(r"(?<![0-9a-fA-F])([0-9a-fA-F]{32,64})(?![0-9a-fA-F])")

PNG_SIG = b"\x89PNG\r\n\x1a\n"
PNG_FORBIDDEN_CHUNKS = {b"tEXt", b"iTXt", b"zTXt", b"eXIf"}


def is_allowed_ipv4(ip_str: str) -> bool:
    if ip_str in ALLOWED_EXACT_IPV4:
        return True
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return True  # Not a valid IPv4 (e.g. version string 999.0.0.1)
    for net in ALLOWED_NETS_IPV4:
        if addr in net:
            return True
    return False


def is_allowed_mac(mac_str: str) -> bool:
    norm = mac_str.lower().replace("-", ":")
    if norm in ALLOWED_MAC_EXACT:
        return True
    for pfx in ALLOWED_MAC_PREFIXES:
        if norm.startswith(pfx):
            return True
    return False


def looks_like_placeholder_uri(payload: str) -> bool:
    low = payload.lower()
    if any(ch in payload for ch in ("<", ">", "[", "]", "^", "$", "*", "\\", "{", "}")):
        return True
    if low.startswith(("example.", "host:", "server:", "your-", "your_", "placeholder", "...")):
        return True
    if "example.com" in low or "example.org" in low or "example.net" in low:
        return True
    return False


def looks_like_placeholder_secret(val: str) -> bool:
    low = val.lower()
    if any(tok in low for tok in ("example", "placeholder", "change_me", "changeme", "dryrun", "dummy", "redacted", "xxxx", "00000000", "your_", "your-")):
        return True
    if val.startswith(("<", "${", "{{", "$")):
        return True
    return False


def is_hex_noise(tok: str, line: str, rel_path: str) -> bool:
    low = tok.lower()
    # Skip repeated dummy digits/letters or known integrity / lockfile hashes
    if len(set(low)) <= 3:
        return True
    base = os.path.basename(rel_path).lower()
    if base in ("package-lock.json", "yarn.lock", "pnpm-lock.yaml"):
        return True
    if re.search(r"sha(?:256|384|512)[-:=/\"\s]+" + re.escape(tok), line, re.IGNORECASE):
        return True
    if "integrity" in line.lower() and base.endswith(".json"):
        return True
    return False


def load_extra_patterns(paths: List[str]) -> List[Tuple[str, Pattern[str]]]:
    loaded: List[Tuple[str, Pattern[str]]] = []
    for pstr in paths:
        p = Path(pstr)
        if not p.is_file():
            raise FileNotFoundError(f"Extra patterns file not found: {pstr}")
        for idx, raw in enumerate(p.read_text(encoding="utf-8").splitlines(), 1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("re:"):
                pat = line[3:].strip()
                loaded.append((f"EXTRA_PATTERN({p.name}:{idx})", re.compile(pat, re.IGNORECASE)))
            else:
                loaded.append((f"EXTRA_LITERAL({p.name}:{idx})", re.compile(re.escape(line), re.IGNORECASE)))
    return loaded


def scan_png_chunks(path: Path, rel: str) -> List[Dict[str, str]]:
    findings: List[Dict[str, str]] = []
    try:
        data = path.read_bytes()
    except OSError as exc:
        findings.append({"severity": "ERROR", "rule": "PNG_READ_ERROR", "location": rel, "detail": str(exc)})
        return findings
    if len(data) < 8 or data[:8] != PNG_SIG:
        findings.append({"severity": "WARN", "rule": "PNG_INVALID_HEADER", "location": rel, "detail": "Not a valid PNG signature"})
        return findings
    pos = 8
    while pos + 8 <= len(data):
        length, ctype = struct.unpack(">I4s", data[pos:pos + 8])
        if ctype in PNG_FORBIDDEN_CHUNKS:
            findings.append({
                "severity": "ERROR",
                "rule": "PNG_METADATA_CHUNK",
                "location": rel,
                "detail": f"Forbidden PNG metadata chunk {ctype.decode('ascii', 'replace')} ({length} bytes) — strip metadata before commit",
            })
        pos += 12 + length
        if ctype == b"IEND":
            break
    return findings


def scan_text_lines(
    rel: str,
    lines: List[str],
    extra_patterns: List[Tuple[str, Pattern[str]]],
    is_self: bool = False,
) -> List[Dict[str, str]]:
    findings: List[Dict[str, str]] = []

    def add(sev: str, rule: str, lineno: int, detail: str) -> None:
        findings.append({
            "severity": sev,
            "rule": rule,
            "location": f"{rel}:{lineno}",
            "detail": detail[:160],
        })

    for lineno, line in enumerate(lines, 1):
        # 1. Extra external denylist patterns (always checked even on self!)
        for name, rx in extra_patterns:
            m = rx.search(line)
            if m:
                add("ERROR", name, lineno, f"Matched restricted pattern (length {len(m.group(0))})")

        if is_self:
            continue

        # 2. Private keys / certificates / crypt hashes
        if PEM_KEY_RX.search(line):
            add("ERROR", "PRIVATE_KEY_OR_CERT", lineno, "Embedded PEM key or certificate header")
        if CRYPT_HASH_RX.search(line):
            add("ERROR", "PASSWORD_HASH", lineno, "Embedded password hash ($6$/$5$/$apr1$/bcrypt)")

        # 3. OS user paths
        for m in WIN_USER_PATH_RX.finditer(line):
            user = m.group(1).strip("<>\"'").lower()
            if user not in PLACEHOLDER_USERS:
                add("ERROR", "OS_USER_PATH", lineno, f"Windows user path detected: {m.group(0)}")
        for m in UNIX_USER_PATH_RX.finditer(line):
            user = m.group(1).strip("<>\"'").lower()
            if user not in PLACEHOLDER_USERS:
                add("ERROR", "OS_USER_PATH", lineno, f"Unix user home path detected: {m.group(0)}")

        # 4. Tunnel / proxy URIs with live payloads
        for m in TUNNEL_URI_RX.finditer(line):
            scheme, payload = m.group(1), m.group(2)
            if not looks_like_placeholder_uri(payload):
                add("ERROR", "TUNNEL_URI", lineno, f"Live {scheme}:// URI payload detected")
        if TG_PROXY_URI_RX.search(line):
            add("ERROR", "TG_PROXY_SECRET_URI", lineno, "Live tg://proxy?secret=... URI detected")

        # 5. Well-known API tokens
        for rule_name, rx in API_TOKEN_PATTERNS:
            if rx.search(line):
                add("ERROR", rule_name, lineno, f"API token pattern matched ({rule_name})")

        # 6. Explicit secret assignments
        for m in SECRET_ASSIGN_RX.finditer(line):
            val = m.group(1)
            if not looks_like_placeholder_secret(val):
                add("ERROR", "HARDCODED_SECRET", lineno, "Hardcoded secret/password assignment detected")

        # 7. MAC addresses
        for m in MAC_RX.finditer(line):
            mac = m.group(1)
            if not is_allowed_mac(mac):
                add("ERROR", "HARDCODED_MAC", lineno, f"Non-documentation MAC address: {mac}")

        # 8. IPv4 addresses (per-match UA prefix check so minified bundles are fully scanned)
        allow_test_ip = bool(PRIVACY_ALLOW_TEST_IP_RX.search(line))
        if not allow_test_ip:
            for m in IPV4_RX.finditer(line):
                ip = m.group(1)
                if is_allowed_ipv4(ip):
                    continue
                prefix = line[max(0, m.start() - 24):m.start()]
                if UA_VERSION_PREFIX_RX.search(prefix):
                    continue
                add("ERROR", "HARDCODED_IPV4", lineno, f"Non-allowed IPv4 address: {ip}")

        # 9. Standalone high-entropy hex secrets (32..64 chars, mixed hex digits)
        for m in HEX32_RX.finditer(line):
            tok = m.group(1)
            if not is_hex_noise(tok, line, rel) and any(c in "abcdefABCDEF" for c in tok) and any(c.isdigit() for c in tok):
                add("WARN", "HIGH_ENTROPY_HEX", lineno, f"Suspicious {len(tok)}-char hex token")

    return findings


def scan_working_tree(
    root: Path,
    extra_patterns: List[Tuple[str, Pattern[str]]],
) -> Tuple[int, List[Dict[str, str]]]:
    findings: List[Dict[str, str]] = []
    files_scanned = 0
    self_resolved = Path(__file__).resolve()

    for dirpath, dirnames, filenames in os.walk(root):
        cur_dir = Path(dirpath)
        rel_dir = cur_dir.relative_to(root)
        rel_dir_posix = "" if rel_dir == Path(".") else rel_dir.as_posix()
        dirnames[:] = [
            d for d in sorted(dirnames)
            if d not in SKIP_DIRS
            and (f"{rel_dir_posix}/{d}" if rel_dir_posix else d) not in SKIP_REL_DIRS
        ]

        # Check forbidden directory names if they contain any files
        if any(part.lower() in FORBIDDEN_DIR_NAMES for part in rel_dir.parts) and filenames:
            findings.append({
                "severity": "ERROR",
                "rule": "FORBIDDEN_DIR",
                "location": rel_dir.as_posix(),
                "detail": "Sensitive runtime directory must not be committed",
            })

        for fname in sorted(filenames):
            fpath = cur_dir / fname
            rel = fpath.relative_to(root).as_posix()
            low_name = fname.lower()
            ext = fpath.suffix.lower()

            # Check filename against extra patterns too
            for name, rx in extra_patterns:
                if rx.search(rel):
                    findings.append({
                        "severity": "ERROR",
                        "rule": name,
                        "location": rel,
                        "detail": "Filename matched restricted pattern",
                    })

            # Forbidden filenames / extensions
            if low_name in FORBIDDEN_FILENAMES or any(low_name.startswith(p) for p in FORBIDDEN_NAME_PREFIXES):
                findings.append({
                    "severity": "ERROR",
                    "rule": "FORBIDDEN_FILENAME",
                    "location": rel,
                    "detail": f"Sensitive runtime/secret file forbidden in repository: {fname}",
                })
                continue
            if ext in FORBIDDEN_EXTS:
                findings.append({
                    "severity": "ERROR",
                    "rule": "FORBIDDEN_EXTENSION",
                    "location": rel,
                    "detail": f"Sensitive key/cert/encrypted file extension forbidden: {fname}",
                })
                continue

            files_scanned += 1
            if ext == ".png":
                findings.extend(scan_png_chunks(fpath, rel))
                continue
            if ext in BINARY_EXTS:
                continue

            try:
                raw = fpath.read_bytes()
            except OSError as exc:
                findings.append({"severity": "WARN", "rule": "READ_ERROR", "location": rel, "detail": str(exc)})
                continue
            if b"\x00" in raw[:4096]:
                continue  # Binary file

            text = raw.decode("utf-8", errors="replace")
            is_self = (fpath.resolve() == self_resolved)
            findings.extend(scan_text_lines(rel, text.splitlines(), extra_patterns, is_self=is_self))

    return files_scanned, findings


def scan_git_history(
    root: Path,
    extra_patterns: List[Tuple[str, Pattern[str]]],
) -> List[Dict[str, str]]:
    findings: List[Dict[str, str]] = []
    if not (root / ".git").exists():
        return findings

    # 1. Commit metadata (author/committer name, email, message)
    meta_proc = subprocess.run(
        ["git", "-C", str(root), "log", "--all", "--format=COMMIT:%H%n%an <%ae>%n%cn <%ce>%n%B%n---END---"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if meta_proc.returncode == 0 and meta_proc.stdout:
        cur_commit = "unknown"
        buf: List[str] = []
        for line in meta_proc.stdout.splitlines():
            if line.startswith("COMMIT:"):
                cur_commit = line[7:19]
                buf = []
            elif line == "---END---":
                findings.extend(scan_text_lines(f"git-commit:{cur_commit}", buf, extra_patterns, is_self=False))
                buf = []
            else:
                buf.append(line)

    # 2. All added diff lines across entire git history
    diff_proc = subprocess.run(
        ["git", "-C", str(root), "log", "--all", "-p", "--no-color"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if diff_proc.returncode == 0 and diff_proc.stdout:
        cur_commit = "unknown"
        cur_file = "unknown"
        added_lines: List[str] = []

        def flush_diff() -> None:
            if not added_lines:
                return
            is_self = cur_file.endswith("scripts/check-privacy.py")
            findings.extend(scan_text_lines(f"git:{cur_commit}:{cur_file}", added_lines, extra_patterns, is_self=is_self))

        for line in diff_proc.stdout.splitlines():
            if line.startswith("commit "):
                flush_diff()
                added_lines = []
                cur_commit = line.split()[1][:12]
            elif line.startswith("+++ b/"):
                flush_diff()
                added_lines = []
                cur_file = line[6:]
            elif line.startswith("+") and not line.startswith("+++"):
                added_lines.append(line[1:])
        flush_diff()

    return findings


def main() -> int:
    parser = argparse.ArgumentParser(description="RouterCtl static privacy & secret scanner")
    parser.add_argument("--root", default=str(Path(__file__).resolve().parent.parent), help="Repository root directory")
    parser.add_argument("--strict", action="store_true", help="Treat warnings as failures")
    parser.add_argument("--git-history", action="store_true", help="Also scan all git commits and diffs")
    parser.add_argument("--extra-patterns-file", action="append", default=[], help="External denylist file (outside repo)")
    parser.add_argument("--json", action="store_true", help="Output JSON report")
    args = parser.parse_args()

    root = Path(args.root).resolve()
    if not root.is_dir():
        print(f"ERROR: Root directory does not exist: {root}", file=sys.stderr)
        return 2

    try:
        extra_patterns = load_extra_patterns(args.extra_patterns_file)
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    files_scanned, findings = scan_working_tree(root, extra_patterns)
    if args.git_history:
        findings.extend(scan_git_history(root, extra_patterns))

    errors = [f for f in findings if f["severity"] == "ERROR"]
    warns = [f for f in findings if f["severity"] != "ERROR"]
    failed = bool(errors) or (args.strict and bool(warns))

    if args.json:
        print(json.dumps({
            "ok": not failed,
            "root": str(root),
            "files_scanned": files_scanned,
            "errors": len(errors),
            "warnings": len(warns),
            "findings": findings,
        }, ensure_ascii=False, indent=2))
    else:
        for f in findings:
            print(f"[{f['severity']}] {f['rule']} @ {f['location']}: {f['detail']}")
        status = "FAIL" if failed else "PASS"
        print(
            f"\nPrivacy check {status}: scanned {files_scanned} files "
            f"({len(errors)} errors, {len(warns)} warnings, strict={args.strict}, git_history={args.git_history})"
        )

    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
