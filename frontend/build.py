#!/usr/bin/env python3
"""
Portable build pipeline & 7 automated quality gates for RouterCtl frontend.
Zero hardcoded paths, shell=False, local pinned esbuild & terser.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SRC = ROOT / "src"
DIST = ROOT / "dist"
WEB = ROOT.parent / "web"
TESTS = ROOT / "tests" / "core.test.mjs"

RUNTIME_ASSETS = (
    "index.html",
    "app.css",
    "app.js",
    "presets.json",
    "icons-brands.svg",
    "fonts/ui.woff2",
)

ESBUILD_JS = ROOT / "node_modules" / "esbuild" / "bin" / "esbuild"
TERSER_JS = ROOT / "node_modules" / "terser" / "bin" / "terser"

CORE_GZ_LIMIT = 49152  # 48 KB
CORE_GZ_WARN = 46080   # 45 KB
PRESETS_GZ_LIMIT = 4096  # 4 KB

SPACING_PROPS = {
    "padding", "padding-top", "padding-right", "padding-bottom", "padding-left",
    "padding-block", "padding-block-start", "padding-block-end",
    "padding-inline", "padding-inline-start", "padding-inline-end",
    "margin", "margin-top", "margin-right", "margin-bottom", "margin-left",
    "margin-block", "margin-block-start", "margin-block-end",
    "margin-inline", "margin-inline-start", "margin-inline-end",
    "gap", "row-gap", "column-gap",
    "inset", "inset-block", "inset-block-start", "inset-block-end",
    "inset-inline", "inset-inline-start", "inset-inline-end",
    "top", "right", "bottom", "left",
    "border-radius", "border-top-left-radius", "border-top-right-radius",
    "border-bottom-left-radius", "border-bottom-right-radius",
    "border-start-start-radius", "border-start-end-radius",
    "border-end-start-radius", "border-end-end-radius",
}

DYNAMIC_CLASS_PREFIXES = (
    "ic-c",
    "b-",
    "pill-",
    "dot-",
    "pbar-",
    "banner-",
    "spark-",
)

DYNAMIC_EXACT_CLASSES = {
    "t-ok",
    "t-warn",
    "t-err",
}

L0_ALLOWED_SELECTORS = {".rail", ".nav", ".log"}

REQUIRED_PRESET_CATS = {"ai", "games", "ru", "social", "dev", "media"}


def run_cmd(args: list[str], *, input_bytes: bytes | None = None, capture: bool = False) -> subprocess.CompletedProcess:
    proc = subprocess.run(
        args,
        cwd=ROOT,
        input=input_bytes,
        capture_output=capture,
        shell=False,
    )
    if proc.returncode != 0:
        if capture:
            if proc.stdout:
                sys.stdout.write(proc.stdout.decode("utf-8", errors="replace"))
            if proc.stderr:
                sys.stderr.write(proc.stderr.decode("utf-8", errors="replace"))
        raise RuntimeError(f"Command failed ({proc.returncode}): {' '.join(args)}")
    return proc


def sha10(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()[:10]


def strip_css_comments(text: str) -> str:
    return re.sub(r"/\*.*?\*/", "", text, flags=re.S)


def strip_js_comments(text: str) -> str:
    """Strip // and /* */ comments while preserving string/template/regex literals."""
    out: list[str] = []
    i = 0
    n = len(text)
    prev_sig = ""
    while i < n:
        ch = text[i]
        if ch in ('"', "'", "`"):
            quote = ch
            out.append(ch)
            i += 1
            while i < n:
                c = text[i]
                out.append(c)
                if c == "\\" and i + 1 < n:
                    out.append(text[i + 1])
                    i += 2
                    continue
                i += 1
                if c == quote:
                    break
            prev_sig = quote
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            i += 2
            while i < n and text[i] != "\n":
                i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            i += 2
            while i + 1 < n and not (text[i] == "*" and text[i + 1] == "/"):
                i += 1
            i += 2
            continue
        # Preserve regex literals so quotes inside /.../ don't confuse string scanners
        if ch == "/" and prev_sig in ("", "=", "(", ",", "[", "!", "&", "|", "?", ":", ";", "{", "}", "\n"):
            out.append(ch)
            i += 1
            in_cls = False
            while i < n:
                c = text[i]
                out.append(c)
                if c == "\\" and i + 1 < n:
                    out.append(text[i + 1])
                    i += 2
                    continue
                if c == "[":
                    in_cls = True
                elif c == "]":
                    in_cls = False
                elif c == "/" and not in_cls:
                    i += 1
                    break
                elif c == "\n":
                    i += 1
                    break
                i += 1
            prev_sig = "/"
            continue
        out.append(ch)
        if not ch.isspace():
            prev_sig = ch
        i += 1
    return "".join(out)


def extract_js_string_literals(js_code: str) -> list[str]:
    """Return all quoted strings and template literal text chunks (skipping regex literals)."""
    clean = strip_js_comments(js_code)
    lits: list[str] = []
    i = 0
    n = len(clean)
    prev_sig = ""
    while i < n:
        ch = clean[i]
        # Skip regex literals
        if ch == "/" and prev_sig in ("", "=", "(", ",", "[", "!", "&", "|", "?", ":", ";", "{", "}", "\n"):
            i += 1
            in_cls = False
            while i < n:
                c = clean[i]
                if c == "\\" and i + 1 < n:
                    i += 2
                    continue
                if c == "[":
                    in_cls = True
                elif c == "]":
                    in_cls = False
                elif c == "/" and not in_cls:
                    i += 1
                    break
                elif c == "\n":
                    i += 1
                    break
                i += 1
            prev_sig = "/"
            continue
        if ch in ('"', "'"):
            q = ch
            i += 1
            buf: list[str] = []
            while i < n:
                c = clean[i]
                if c == "\\" and i + 1 < n:
                    buf.append(clean[i : i + 2])
                    i += 2
                    continue
                if c == q:
                    i += 1
                    break
                buf.append(c)
                i += 1
            lits.append("".join(buf))
            prev_sig = q
            continue
        if ch == "`":
            i += 1
            buf = []
            while i < n:
                c = clean[i]
                if c == "\\" and i + 1 < n:
                    buf.append(clean[i : i + 2])
                    i += 2
                    continue
                if c == "$" and i + 1 < n and clean[i + 1] == "{":
                    lits.append("".join(buf))
                    buf = []
                    i += 2
                    depth = 1
                    expr_start = i
                    while i < n and depth > 0:
                        ec = clean[i]
                        if ec in ('"', "'"):
                            eq = ec
                            i += 1
                            while i < n:
                                if clean[i] == "\\" and i + 1 < n:
                                    i += 2
                                    continue
                                if clean[i] == eq:
                                    i += 1
                                    break
                                i += 1
                            continue
                        if ec == "{":
                            depth += 1
                        elif ec == "}":
                            depth -= 1
                            if depth == 0:
                                break
                        i += 1
                    lits.extend(extract_js_string_literals(clean[expr_start:i]))
                    i += 1
                    continue
                if c == "`":
                    lits.append("".join(buf))
                    i += 1
                    break
                buf.append(c)
                i += 1
            prev_sig = "`"
            continue
        if not ch.isspace():
            prev_sig = ch
        i += 1
    return lits


def split_call_args(arg_str: str) -> list[str]:
    """Split a JS argument list at top-level commas, respecting quotes, parens, brackets, braces."""
    args: list[str] = []
    buf: list[str] = []
    depth = 0
    i = 0
    n = len(arg_str)
    while i < n:
        c = arg_str[i]
        if c in ('"', "'", "`"):
            q = c
            buf.append(c)
            i += 1
            while i < n:
                ch = arg_str[i]
                buf.append(ch)
                if ch == "\\" and i + 1 < n:
                    buf.append(arg_str[i + 1])
                    i += 2
                    continue
                i += 1
                if ch == q:
                    break
            continue
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth = max(0, depth - 1)
        elif c == "," and depth == 0:
            args.append("".join(buf).strip())
            buf = []
            i += 1
            continue
        buf.append(c)
        i += 1
    if buf:
        args.append("".join(buf).strip())
    return args


def extract_call_arg_strings(js_code: str, func_name: str, arg_index: int) -> list[str]:
    """Find calls to `func_name(...)` and extract literal string argument at `arg_index`."""
    out: list[str] = []
    rx = re.compile(rf"(?<![.\w$])\b{re.escape(func_name)}\s*\(")
    n = len(js_code)
    for m in rx.finditer(js_code):
        i = m.end()
        depth = 1
        while i < n and depth > 0:
            c = js_code[i]
            if c in ('"', "'", "`"):
                q = c
                i += 1
                while i < n:
                    if js_code[i] == "\\" and i + 1 < n:
                        i += 2
                        continue
                    if js_code[i] == q:
                        i += 1
                        break
                    i += 1
                continue
            if c == "(":
                depth += 1
            elif c == ")":
                depth -= 1
                if depth == 0:
                    break
            i += 1
        args = split_call_args(js_code[m.end() : i])
        if len(args) > arg_index:
            lit_m = re.fullmatch(r'["\']([a-z0-9-]+)["\']', args[arg_index])
            if lit_m:
                out.append(lit_m.group(1))
    return out


def build_artifacts() -> dict[str, object]:
    if not ESBUILD_JS.exists() or not TERSER_JS.exists():
        raise RuntimeError("Missing local esbuild/terser. Run `npm ci` inside frontend/.")

    DIST.mkdir(parents=True, exist_ok=True)
    (DIST / "fonts").mkdir(parents=True, exist_ok=True)

    # 1. Static hashed assets
    woff_src = SRC / "fonts" / "ui.woff2"
    svg_src = SRC / "icons-brands.svg"
    presets_src = SRC / "presets.json"

    woff_bytes = woff_src.read_bytes()
    svg_bytes = svg_src.read_bytes()
    presets_obj = json.loads(presets_src.read_text(encoding="utf-8"))
    presets_min = json.dumps(presets_obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")

    font_h = sha10(woff_bytes)
    svg_h = sha10(svg_bytes)
    presets_h = sha10(presets_min)

    (DIST / "fonts" / "ui.woff2").write_bytes(woff_bytes)
    (DIST / "icons-brands.svg").write_bytes(svg_bytes)
    (DIST / "presets.json").write_bytes(presets_min)

    # 2. Bundle & minify CSS via esbuild
    css_proc = run_cmd(
        [
            "node", str(ESBUILD_JS),
            str(SRC / "css" / "app.css"),
            "--bundle", "--minify", "--target=chrome115", "--charset=utf8",
            "--external:fonts/*",
        ],
        capture=True,
    )
    css_text = css_proc.stdout.decode("utf-8").replace("FONTHASH", font_h)
    css_bytes = css_text.encode("utf-8")
    css_h = sha10(css_bytes)
    (DIST / "app.css").write_bytes(css_bytes)

    # 3. Bundle JS via esbuild -> pipe to terser
    esb_js = run_cmd(
        [
            "node", str(ESBUILD_JS),
            str(SRC / "js" / "main.js"),
            "--bundle", "--minify", "--format=iife", "--target=chrome115", "--charset=utf8",
        ],
        capture=True,
    )
    terser_proc = run_cmd(
        [
            "node", str(TERSER_JS),
            "--compress", "passes=3,ecma=2022,toplevel=true,unsafe_arrows=true,pure_getters=true,hoist_funs=true,inline=3",
            "--mangle", "toplevel=true",
            "--ecma", "2022",
        ],
        input_bytes=esb_js.stdout,
        capture=True,
    )
    js_bytes = terser_proc.stdout
    js_h = sha10(js_bytes)
    (DIST / "app.js").write_bytes(js_bytes)

    # 4. Build index.html with injected content hashes
    html_src = (SRC / "index.html").read_text(encoding="utf-8")
    html_out = (
        re.sub(r">\s+<", "><", html_src.strip())
        .replace("CSSHASH", css_h)
        .replace("JSHASH", js_h)
        .replace("FONTHASH", font_h)
        .replace("SVGHASH", svg_h)
        .replace("PRESETHASH", presets_h)
        + "\n"
    )
    html_bytes = html_out.encode("utf-8")
    (DIST / "index.html").write_bytes(html_bytes)

    return {
        "html_src": html_src,
        "html_out": html_out,
        "html_bytes": html_bytes,
        "css_bytes": css_bytes,
        "js_bytes": js_bytes,
        "presets_bytes": presets_min,
        "presets_obj": presets_obj,
        "woff_bytes": woff_bytes,
        "svg_bytes": svg_bytes,
        "hashes": {
            "css": css_h,
            "js": js_h,
            "font": font_h,
            "svg": svg_h,
            "presets": presets_h,
        },
    }


def check_gate_1_budget(art: dict[str, object]) -> list[str]:
    errs: list[str] = []
    gz_h = len(gzip.compress(art["html_bytes"], 5))
    gz_c = len(gzip.compress(art["css_bytes"], 5))
    gz_j = len(gzip.compress(art["js_bytes"], 5))
    gz_p = len(gzip.compress(art["presets_bytes"], 5))
    core_gz = gz_h + gz_c + gz_j
    hashes = art["hashes"]

    print(f"  index.html:                  raw={len(art['html_bytes']):6d} B | gz5={gz_h:6d} B")
    print(f"  app.css?v={hashes['css']}:       raw={len(art['css_bytes']):6d} B | gz5={gz_c:6d} B")
    print(f"  app.js?v={hashes['js']}:        raw={len(art['js_bytes']):6d} B | gz5={gz_j:6d} B")
    print(f"  CORE (3 files):              raw={len(art['html_bytes'])+len(art['css_bytes'])+len(art['js_bytes']):6d} B | gz5={core_gz:6d} B ({core_gz/1024:.2f} / 48.00 KB)")
    print(f"  presets.json?v={hashes['presets']}:  raw={len(art['presets_bytes']):6d} B | gz5={gz_p:6d} B ({gz_p/1024:.2f} / 4.00 KB)")
    print(f"  fonts/ui.woff2?v={hashes['font']}: {len(art['woff_bytes']):6d} B")
    print(f"  icons-brands.svg?v={hashes['svg']}: {len(art['svg_bytes']):6d} B")

    if core_gz > CORE_GZ_LIMIT:
        errs.append(f"Core gzip {core_gz} B exceeds {CORE_GZ_LIMIT} B (48 KB)")
    elif core_gz > CORE_GZ_WARN:
        print(f"  [WARN] Core gzip {core_gz} B exceeds 45 KB soft target")
    if gz_p > PRESETS_GZ_LIMIT:
        errs.append(f"presets.json gzip {gz_p} B exceeds {PRESETS_GZ_LIMIT} B (4 KB)")
    return errs


def check_gate_2_csp_xss(art: dict[str, object], js_files: list[Path], css_files: list[Path]) -> list[str]:
    errs: list[str] = []
    forbidden_js = [
        ("innerHTML", re.compile(r"\binnerHTML\b")),
        ("outerHTML", re.compile(r"\bouterHTML\b")),
        ("insertAdjacentHTML", re.compile(r"\binsertAdjacentHTML\b")),
        ("setHTMLUnsafe", re.compile(r"\bsetHTMLUnsafe\b")),
        ("document.write", re.compile(r"\bdocument\.write\b")),
        ("DOMParser", re.compile(r"\bDOMParser\b")),
        ("createContextualFragment", re.compile(r"\bcreateContextualFragment\b")),
        ("eval(", re.compile(r"\beval\s*\(")),
        ("Function(", re.compile(r"(?<![.\w$])\b(?:new\s+)?Function\s*\(")),
        (".style.", re.compile(r"\.style\.")),
        (".style =", re.compile(r"\.style\s*=")),
        ("cssText", re.compile(r"\bcssText\b")),
        ("insertRule", re.compile(r"\binsertRule\b")),
        ("adoptedStyleSheets", re.compile(r"\badoptedStyleSheets\b")),
        ("srcdoc", re.compile(r"\bsrcdoc\b")),
        ("javascript:", re.compile(r"javascript:", re.I)),
        ("setAttribute style", re.compile(r"\b(?:setAttribute|at)\s*\([^)]*[\"'\`]style[\"'\`]")),
        ("el style attr", re.compile(r"\bel\s*\([^,]+,\s*\{[^}]*(?<![a-zA-Z0-9_-])style\s*:")),
    ]

    scan_targets: list[tuple[str, str]] = [
        (str(p.relative_to(ROOT)), p.read_text(encoding="utf-8")) for p in js_files
    ]
    scan_targets.append(("dist/app.js", art["js_bytes"].decode("utf-8")))

    for label, text in scan_targets:
        code_no_comments = strip_js_comments(text)
        for name, rx in forbidden_js:
            if rx.search(code_no_comments):
                errs.append(f"CSP/XSS sink `{name}` found in {label}")

    html = art["html_out"]
    html_checks = [
        ("inline style=", re.compile(r"\sstyle\s*=", re.I)),
        ("inline on*=", re.compile(r"\son[a-z]+\s*=", re.I)),
        ("<style>", re.compile(r"<style\b", re.I)),
        ("inline <script>", re.compile(r"<script(?![^>]*\bsrc=)[^>]*>", re.I)),
        ("non-empty <script src>", re.compile(r"<script[^>]*\bsrc=[^>]*>[^<]+</script>", re.I)),
        ("javascript: URI", re.compile(r"javascript:", re.I)),
        ("external http(s):// asset", re.compile(r"<(?:script|link|img|iframe|audio|video|source)\b[^>]*(?:src|href)\s*=\s*[\"']https?://", re.I)),
    ]
    for name, rx in html_checks:
        if rx.search(html):
            errs.append(f"HTML CSP violation `{name}` in dist/index.html")

    for css_path in css_files:
        css_clean = strip_css_comments(css_path.read_text(encoding="utf-8"))
        if re.search(r"https?://", css_clean, re.I):
            errs.append(f"External http(s):// URL in {css_path.relative_to(ROOT)}")

    return errs


def check_gate_3_tokens(art: dict[str, object], css_files: list[Path]) -> list[str]:
    errs: list[str] = []
    for css_path in css_files:
        if css_path.name == "tokens.css":
            continue
        raw = strip_css_comments(css_path.read_text(encoding="utf-8"))
        no_data = re.sub(r"url\(\s*[\"']?data:[^)]+\)", "url()", raw, flags=re.I)
        hex_hits = re.findall(r"#[0-9a-fA-F]{3,8}\b", no_data)
        rgba_hits = re.findall(r"\brgba?\s*\([^)]*\)", no_data, flags=re.I)
        if hex_hits:
            errs.append(f"Raw hex {hex_hits[:5]} outside tokens.css in {css_path.name}")
        if rgba_hits:
            errs.append(f"Raw rgb/rgba {rgba_hits[:5]} outside tokens.css in {css_path.name}")

    # Also check index.html outside data-URI favicon & theme-color meta
    html_no_data = re.sub(r"data:image/svg\+xml,[^\"']+", "", art["html_out"])
    html_no_meta = re.sub(r"<meta\s+name=\"theme-color\"[^>]*>", "", html_no_data)
    if re.search(r"\brgba?\s*\(", html_no_meta, re.I):
        errs.append("Raw rgb/rgba found in index.html")
    return errs


def check_gate_4_spacing_grid(css_files: list[Path]) -> list[str]:
    errs: list[str] = []
    decl_rx = re.compile(r"(?<![a-zA-Z0-9_-])([a-z-]+)\s*:\s*([^;{}]+)")
    px_rx = re.compile(r"(?<![0-9.])(-?(?:\d+\.\d+|\.\d+|\d+))px\b")

    for css_path in css_files:
        raw = strip_css_comments(css_path.read_text(encoding="utf-8"))
        for match in decl_rx.finditer(raw):
            prop = match.group(1).strip().lower()
            if prop not in SPACING_PROPS:
                continue
            val = match.group(2).strip()
            line_no = raw.count("\n", 0, match.start()) + 1
            for px_m in px_rx.finditer(val):
                num_str = px_m.group(1)
                if "." in num_str:
                    errs.append(
                        f"Fractional px `{px_m.group(0)}` on `{prop}: {val}` ({css_path.name}:{line_no})"
                    )
                    continue
                n = abs(int(num_str))
                if n not in (0, 1, 2, 999) and n % 4 != 0:
                    errs.append(
                        f"Off-4px-grid value `{px_m.group(0)}` on `{prop}: {val}` ({css_path.name}:{line_no})"
                    )
    return errs


def check_gate_5_dead_css_and_svg(art: dict[str, object], css_files: list[Path], js_files: list[Path]) -> list[str]:
    errs: list[str] = []
    html_src = art["html_src"]
    js_all = "\n".join(strip_js_comments(p.read_text(encoding="utf-8")) for p in js_files)

    # 5a. Dead CSS class selectors — scan ONLY HTML class="..." tokens + JS string/template literals (per file!)
    class_tokens: set[str] = set()
    for m in re.findall(r'\bclass\s*=\s*"([^"]+)"', html_src):
        class_tokens.update(m.split())
    for p in js_files:
        for lit in extract_js_string_literals(p.read_text(encoding="utf-8")):
            for tok in re.findall(r"[a-zA-Z_][a-zA-Z0-9_-]*", lit):
                class_tokens.add(tok)

    defined_classes: dict[str, str] = {}
    for css_path in css_files:
        raw = strip_css_comments(css_path.read_text(encoding="utf-8"))
        for sel_block in re.findall(r"([^{}@]+)\{", raw):
            for cls in re.findall(r"\.([a-zA-Z_][a-zA-Z0-9_-]*)", sel_block):
                defined_classes.setdefault(cls, css_path.name)

    dead: list[str] = []
    for cls, fname in sorted(defined_classes.items()):
        if cls in DYNAMIC_EXACT_CLASSES or any(cls.startswith(pref) for pref in DYNAMIC_CLASS_PREFIXES):
            continue
        if cls not in class_tokens:
            dead.append(f".{cls} ({fname})")
    if dead:
        errs.append(f"Dead CSS selectors ({len(dead)}): {', '.join(dead[:15])}")

    # 5b. Strict 100% bijection on #i-* SVG <symbol> definitions vs explicit icon call sites
    syms = set(re.findall(r'id="i-([a-z0-9-]+)"', html_src))
    used: set[str] = set()
    used.update(re.findall(r'href="#i-([a-z0-9-]+)"', html_src))
    used.update(re.findall(r'["\'`]#i-([a-z0-9-]+)["\'`]', js_all))
    used.update(extract_call_arg_strings(js_all, "ic", 0))
    used.update(extract_call_arg_strings(js_all, "ibtn", 0))
    used.update(extract_call_arg_strings(js_all, "btn", 3))
    used.update(extract_call_arg_strings(js_all, "sbtn", 2))
    used.update(extract_call_arg_strings(js_all, "pbtn", 2))
    used.update(extract_call_arg_strings(js_all, "toast", 4))
    used.update(re.findall(r'\bicon\s*:\s*["\']([a-z0-9-]+)["\']', js_all))
    # Command Palette tuple icons inside buildPaletteCommands(): ["Title", "Cat", "icon", fn]
    pal_m = re.search(r"function\s+buildPaletteCommands\s*\([^)]*\)\s*\{(.+?)return\s+cmds;", js_all, flags=re.S)
    if pal_m:
        for t_m in re.finditer(r'\[\s*(?:["\'][^"\']+["\']|`[^`]+`)\s*,\s*["\'][^"\']+["\']\s*,\s*["\']([a-z0-9-]+)["\']', pal_m.group(1)):
            used.add(t_m.group(1))
    # Explicit icon-selection expression in toast.js (`icoName = ...` or inline `ic(isErr ? ... : ...)`)
    for line in re.findall(r'\b(?:icoName\s*=\s*[^;]+;|ic\([^)]*\?[^)]*\))', js_all):
        used.update(re.findall(r'[\?:]\s*["\']([a-z0-9-]+)["\']', line))

    missing = sorted(used - syms)
    unused = sorted(syms - used)
    if missing:
        errs.append(f"Missing SVG symbols: {missing}")
    if unused:
        errs.append(f"Unused SVG symbols: {unused}")
    print(f"  CSS classes checked: {len(defined_classes)} ({len(dead)} dead) | SVG #i-* symbols: {len(syms)} (missing={len(missing)}, unused={len(unused)})")
    return errs


def check_gate_6_a11y_and_copy(art: dict[str, object], css_files: list[Path], js_files: list[Path]) -> list[str]:
    errs: list[str] = []
    html_src = art["html_src"]
    html_out = art["html_out"]
    js_all = "\n".join(p.read_text(encoding="utf-8") for p in js_files)
    css_all = "\n".join(strip_css_comments(p.read_text(encoding="utf-8")) for p in css_files)

    # <button> without type= in HTML
    bad_btns = re.findall(r"<button(?![^>]*\btype=)[^>]*>", html_src, flags=re.I)
    if bad_btns:
        errs.append(f"<button> without type= attribute in index.html: {bad_btns[:3]}")

    # Duplicate id= in index.html
    ids = re.findall(r'\bid="([^"]+)"', html_src)
    dupes = sorted({x for x in ids if ids.count(x) > 1})
    if dupes:
        errs.append(f"Duplicate id= attributes in index.html: {dupes}")

    # Sprite must not have hidden attribute (breaks <use href> in Safari/Firefox)
    if re.search(r"<svg[^>]*defs-svg[^>]*(?<!aria-)hidden", html_src, flags=re.I):
        errs.append("SVG sprite has `hidden` attribute (must use aria-hidden=\"true\" only)")

    # 4 top-level nav links pointing to #dashboard, #bypass, #routes, #system
    nav_links = re.findall(r'<a[^>]*class="nb"[^>]*href="([^"]+)"', html_src)
    if nav_links != ["#dashboard", "#bypass", "#routes", "#system"]:
        # Also allow href before class
        nav_links_alt = re.findall(r'<a[^>]*href="([^"]+)"[^>]*class="nb"', html_src)
        if nav_links_alt != ["#dashboard", "#bypass", "#routes", "#system"]:
            errs.append(f"Expected 4 nav links [#dashboard, #bypass, #routes, #system], got {nav_links or nav_links_alt}")

    # CSS forbidden rules
    if re.search(r"opacity\s*:\s*0?\.[1-9]", css_all):
        errs.append("Forbidden fractional `opacity` (e.g. 0.6) found in CSS (violates WCAG AA contrast law)")
    if re.search(r"font-weight\s*:\s*(?:[789]00|bold)\b", css_all, flags=re.I):
        errs.append("Forbidden `font-weight: 700+/bold` found in CSS")
    if re.search(r"\bitalic\b", css_all, flags=re.I):
        errs.append("Forbidden `italic` found in CSS")
    if "backdrop-filter" in css_all:
        errs.append("Forbidden `backdrop-filter` found in CSS")
    if "linear-gradient" in css_all:
        errs.append("Forbidden `linear-gradient` found in CSS")
    if re.search(r"transition\s*:\s*all\b", css_all, flags=re.I):
        errs.append("Forbidden `transition: all` found in CSS")

    # overflow: hidden on focusable containers (.band, .t-panel, .sw-strip, .choice-grid)
    # and DESIGN.md Law 1: var(--bg-shell) L0 allowlist (.rail, .nav, .log ONLY)
    for sel, body in re.findall(r"([^{}@]+)\{([^{}]+)\}", css_all):
        if re.search(r"\.(?:band|t-panel|sw-strip|choice-grid)\b", sel) and re.search(r"overflow(?:-[xy])?\s*:\s*hidden\b", body):
            errs.append(f"Forbidden `overflow: hidden` on focusable container `{sel.strip()}`")
        if re.search(r"background(?:-color)?\s*:\s*var\(--bg-shell\)", body):
            parts = [p.strip() for p in sel.split(",") if p.strip()]
            for p in parts:
                if p not in L0_ALLOWED_SELECTORS:
                    errs.append(f"DESIGN.md Law 1 violation: `var(--bg-shell)` (L0) used on `{p}` (allowed: {sorted(L0_ALLOWED_SELECTORS)})")

    # ASCII "..." in UI strings (HTML or JS string literals — parsed safely via tokenizer)
    if "..." in html_out:
        errs.append("ASCII `...` found in index.html (use typographic `…`)")
    for js_path in js_files:
        for lit in extract_js_string_literals(js_path.read_text(encoding="utf-8")):
            if "..." in lit:
                errs.append(f"ASCII `...` in string literal in {js_path.name}: {lit[:40]}")

    # ВКЛ / ВЫКЛ all-caps
    if re.search(r"\b(?:ВКЛ|ВЫКЛ)\b", html_src + "\n" + js_all):
        errs.append("Forbidden ALL-CAPS `ВКЛ`/`ВЫКЛ` found in HTML/JS")

    # Literal UI emojis (ignoring unicode escape syntax \u{...} / \uXXXX)
    js_no_esc = re.sub(r"\\u\{[^}]+\}|\\u[0-9A-Fa-f]{4}", "", js_all)
    if re.search(r"[\U0001F300-\U0001FAFF\u2600-\u27BF]", html_src + js_no_esc):
        errs.append("Literal UI emoji found in HTML/JS")

    # Required ARIA patterns present in runtime
    for token in ('role: "tabpanel"', '"aria-controls"', '"aria-current"'):
        if token not in js_all and token.replace(": ", "=") not in html_src:
            errs.append(f"Missing required ARIA contract `{token}`")

    # Presets integrity: 27 presets & all 6 categories + brand SVG symbol parity
    presets = art["presets_obj"].get("presets", [])
    if len(presets) != 27:
        errs.append(f"Expected 27 Quick Presets in src/presets.json, found {len(presets)}")
    seen_cats = {p.get("cat") for p in presets}
    if not REQUIRED_PRESET_CATS.issubset(seen_cats):
        errs.append(f"Missing preset categories: {REQUIRED_PRESET_CATS - seen_cats}")
    brand_syms = set(re.findall(r'id="b-([a-z0-9-]+)"', art["svg_bytes"].decode("utf-8")))
    icon_slugs = {row[0] for row in art["presets_obj"].get("icons", []) if isinstance(row, list) and row}
    preset_icons = {p.get("icon") for p in presets if p.get("icon")}
    missing_brands = sorted((icon_slugs | preset_icons) - brand_syms)
    if missing_brands:
        errs.append(f"Missing brand SVG symbols in icons-brands.svg: {missing_brands}")

    return errs


def check_gate_7_syntax_and_tests() -> list[str]:
    errs: list[str] = []
    try:
        run_cmd(["node", "--check", str(DIST / "app.js")], capture=True)
    except RuntimeError as exc:
        errs.append(f"node --check dist/app.js failed: {exc}")
    try:
        res = run_cmd(["node", "--test", "--test-reporter=tap", str(TESTS)], capture=True)
        out = res.stdout.decode("utf-8", errors="replace").strip()
        summary = [ln[2:] for ln in out.splitlines() if re.match(r"^# (?:tests|pass|fail|duration_ms)\b", ln)]
        if summary:
            print("  " + " | ".join(summary))
    except RuntimeError as exc:
        errs.append(f"node --test tests/core.test.mjs failed: {exc}")
    return errs


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def sync_web() -> int:
    print(f"\n[Syncing {len(RUNTIME_ASSETS)} runtime assets -> {WEB}]")
    WEB.mkdir(parents=True, exist_ok=True)
    expected = {Path(rel) for rel in RUNTIME_ASSETS}
    # Remove any stale files inside web/ that are not part of the 6 runtime assets
    for existing in sorted(WEB.rglob("*"), reverse=True):
        rel = existing.relative_to(WEB)
        if existing.is_file() and rel not in expected:
            existing.unlink()
        elif existing.is_dir() and not any(existing.iterdir()):
            existing.rmdir()

    mismatches = 0
    for rel in RUNTIME_ASSETS:
        src_p = DIST / rel
        dst_p = WEB / rel
        if not src_p.exists():
            print(f"  [FAIL] Missing dist asset: {rel}")
            mismatches += 1
            continue
        dst_p.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src_p, dst_p)
        h_dist = sha256_file(src_p)
        h_web = sha256_file(dst_p)
        if h_dist != h_web:
            print(f"  [FAIL] SHA-256 mismatch on {rel}: dist={h_dist} web={h_web}")
            mismatches += 1
        else:
            print(f"  [MATCH] {rel:20s} {dst_p.stat().st_size:7d} B  sha256={h_web}")
    if mismatches:
        print(f"WEB SYNC FAILED with {mismatches} error(s).")
        return 1
    print(f"WEB SYNC PASSED ({len(RUNTIME_ASSETS)}/{len(RUNTIME_ASSETS)} SHA-256 exact match).")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Build RouterCtl frontend and verify all 7 quality gates.")
    ap.add_argument("--sync-web", action="store_true", help="Copy 6 built runtime assets from dist/ into ../web/ with SHA-256 verification.")
    args = ap.parse_args(argv)

    print("Building RouterCtl frontend...")
    art = build_artifacts()

    css_files = sorted((SRC / "css").glob("*.css"))
    js_files = sorted((SRC / "js").rglob("*.js"))

    gates = [
        ("Gate 1: Gzip Budget (<= 48 KB core, <= 4 KB presets)", lambda: check_gate_1_budget(art)),
        ("Gate 2: Strict CSP & 0 XSS Sinks", lambda: check_gate_2_csp_xss(art, js_files, css_files)),
        ("Gate 3: Zero Raw #hex/rgba Outside tokens.css", lambda: check_gate_3_tokens(art, css_files)),
        ("Gate 4: Property-Level 4px Spacing Grid", lambda: check_gate_4_spacing_grid(css_files)),
        ("Gate 5: Zero Dead CSS & 100% SVG Bijection", lambda: check_gate_5_dead_css_and_svg(art, css_files, js_files)),
        ("Gate 6: Static A11y, Visual Laws & Copy", lambda: check_gate_6_a11y_and_copy(art, css_files, js_files)),
        ("Gate 7: JS Syntax & Core Unit Tests", check_gate_7_syntax_and_tests),
    ]

    total_fails = 0
    for title, fn in gates:
        print(f"\n[{title}]")
        errs = fn()
        if errs:
            total_fails += len(errs)
            for err in errs:
                print(f"  [FAIL] {err}")
        else:
            print("  [PASS]")

    if total_fails:
        print(f"\nBUILD FAILED with {total_fails} gate violation(s).")
        return 1

    print("\nALL 7 GATES PASSED.")
    if args.sync_web:
        return sync_web()
    return 0


if __name__ == "__main__":
    sys.exit(main())
