#!/usr/bin/env python3
"""SecretFinder-pro - discover secrets and sensitive values in web responses and JS."""

from __future__ import annotations

import argparse
import base64
import concurrent.futures
import glob
import html as html_escape
import http.server
import json
import os
import random
import re
import secrets
import string
import sys
import threading
import time
import urllib.parse
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

import requests
import urllib3

try:
    import jsbeautifier
except ImportError:  # pragma: no cover - dependency is listed, fallback keeps CLI help usable.
    jsbeautifier = None

try:
    from lxml import html
except ImportError:  # pragma: no cover - dependency is listed, regex extraction remains available.
    html = None

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


DEFAULT_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
)

PROJECT_NAME = "SecretFinder-pro"
PROJECT_VERSION = "v1"
AUTHOR = "BimBoxH4"
REPOSITORY_URL = "https://github.com/BimBoxH4/SecretFinder-pro"

BANNER = r"""
   _____                 __  _______           __              
  / ___/___  ___________/ /_/ ____(_)___  ____/ /__  _____     
  \__ \/ _ \/ ___/ ___/ __/ /_  / / __ \/ __  / _ \/ ___/     
 ___/ /  __/ /__/ /  / /_/ __/ / / / / / /_/ /  __/ /         
/____/\___/\___/_/   \__/_/   /_/_/ /_/\__,_/\___/_/          
                       SecretFinder-pro v1                     
"""

RANDOM_USER_AGENTS = [
    DEFAULT_USER_AGENT,
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4) AppleWebKit/605.1.15 "
    "(KHTML, like Gecko) Version/17.4 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/123.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:124.0) Gecko/20100101 Firefox/124.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14.4; rv:124.0) Gecko/20100101 Firefox/124.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 "
    "(KHTML, like Gecko) Version/17.4 Mobile/15E148 Safari/604.1",
]

ASSET_URL_RE = re.compile(
    r"(?P<quote>['\"])(?P<url>(?:https?:)?//[^'\"]+?\.(?:js|mjs|cjs|json|json5|map)(?:\?[^'\"]*)?|/[^'\"]+?\.(?:js|mjs|cjs|json|json5|map)(?:\?[^'\"]*)?|[^'\"]+?\.(?:js|mjs|cjs|json|json5|map)(?:\?[^'\"]*)?)(?P=quote)",
    re.IGNORECASE,
)

THREAD_LOCAL = threading.local()

PATTERNS = {
    "google_api": r"AIza[0-9A-Za-z-_]{35}",
    "firebase": r"AAAA[A-Za-z0-9_-]{7}:[A-Za-z0-9_-]{140}",
    "google_captcha": r"6L[0-9A-Za-z-_]{38}|6[0-9A-Za-z_-]{39}",
    "google_oauth": r"ya29\.[0-9A-Za-z\-_]+",
    "amazon_aws_access_key_id": r"A[SK]IA[0-9A-Z]{16}",
    "amazon_mws_auth_token": r"amzn\.mws\.[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
    "amazon_aws_url": r"[a-zA-Z0-9._-]+\.s3\.amazonaws\.com|s3://[a-zA-Z0-9._/-]+|s3\.amazonaws\.com/[a-zA-Z0-9._/-]+",
    "aws_secret_access_key": r"(?i)aws(.{0,20})?(secret|private)?(.{0,20})?[=:]\s*[\"']?([A-Za-z0-9/+=]{40})[\"']?",
    "facebook_access_token": r"EAACEdEose0cBA[0-9A-Za-z]+",
    "authorization_basic": r"basic\s+[a-zA-Z0-9=:_+/-]{5,100}",
    "authorization_bearer": r"bearer\s+[a-zA-Z0-9_.=:+/-]{5,200}",
    "authorization_api": r"api[_-]?key[\s:=\"']+[a-zA-Z0-9_.-]{5,120}",
    "mailgun_api_key": r"key-[0-9a-zA-Z]{32}",
    "twilio_api_key": r"SK[0-9a-fA-F]{32}",
    "twilio_account_sid": r"AC[a-zA-Z0-9_-]{32}",
    "twilio_app_sid": r"AP[a-zA-Z0-9_-]{32}",
    "paypal_braintree_access_token": r"access_token\$production\$[0-9a-z]{16}\$[0-9a-f]{32}",
    "square_oauth_secret": r"sq0csp-[0-9A-Za-z\-_]{43}|sq0[a-z]{3}-[0-9A-Za-z\-_]{22,43}",
    "square_access_token": r"sqOatp-[0-9A-Za-z\-_]{22}|EAAA[a-zA-Z0-9]{60}",
    "stripe_standard_api": r"sk_live_[0-9a-zA-Z]{24,99}",
    "stripe_restricted_api": r"rk_live_[0-9a-zA-Z]{24,99}",
    "github_access_token": r"gh[pousr]_[A-Za-z0-9_]{36,255}|github_pat_[A-Za-z0-9_]{80,255}",
    "github_basic_auth_url": r"[a-zA-Z0-9_.-]+:[a-zA-Z0-9_\-.]+@github\.com",
    "gitlab_access_token": r"glpat-[A-Za-z0-9_\-]{20,255}",
    "slack_token": r"xox[baprs]-[A-Za-z0-9-]{10,255}",
    "discord_token": r"[MN][A-Za-z\d]{23}\.[\w-]{6}\.[\w-]{27}",
    "jwt": r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_.+/=-]*",
    "rsa_private_key": r"-----BEGIN RSA PRIVATE KEY-----",
    "ssh_dsa_private_key": r"-----BEGIN DSA PRIVATE KEY-----",
    "ssh_ec_private_key": r"-----BEGIN EC PRIVATE KEY-----",
    "pgp_private_block": r"-----BEGIN PGP PRIVATE KEY BLOCK-----",
    "private_key_block": r"-----BEGIN [A-Z ]*PRIVATE KEY-----",
    "heroku_api_key": r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}",
    "openai_api_key": r"sk-(?:proj-)?[A-Za-z0-9_-]{32,200}",
    "anthropic_api_key": r"sk-ant-[A-Za-z0-9_-]{32,200}",
    "groq_api_key": r"gsk_[A-Za-z0-9]{32,200}",
    "huggingface_token": r"hf_[A-Za-z0-9]{30,200}",
    "replicate_api_token": r"r8_[A-Za-z0-9]{30,200}",
    "cohere_api_key": r"(?i)cohere[_-]?(api[_-]?)?key[\s:=\"']+[A-Za-z0-9_-]{20,120}",
    "pinecone_api_key": r"(?i)pinecone[_-]?(api[_-]?)?key[\s:=\"']+[A-Za-z0-9_-]{20,120}",
    "mistral_api_key": r"(?i)mistral[_-]?(api[_-]?)?key[\s:=\"']+[A-Za-z0-9_-]{20,120}",
    "deepseek_api_key": r"(?i)deepseek[_-]?(api[_-]?)?key[\s:=\"']+sk-[A-Za-z0-9]{32,200}",
    "generic_secret": r"(?i)(client_secret|secret_key|app_secret|access_secret)[\s:=\"']+[A-Za-z0-9_.\-/+=]{8,200}",
    "generic_password": r"(?i)(password|passwd|pwd)[\s:=\"']+[^\s'\"<>]{4,120}",
    "generic_token": r"(?i)(access_token|refresh_token|auth_token|id_token)[\s:=\"']+[A-Za-z0-9_.\-/+=]{10,300}",
    "windows_product_key": r"\b[A-Z0-9]{5}(?:-[A-Z0-9]{5}){4}\b",
    "license_key": r"(?i)(license|serial|product)[_-]?key[\s:=\"']+[A-Z0-9-]{10,80}",
}

HTML_TEMPLATE = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>SecretFinder-pro v1 Report</title>
  <style>
    :root { color-scheme: light dark; --bg:#0f172a; --panel:#111827; --card:#1f2937; --muted:#94a3b8; --text:#e5e7eb; --accent:#38bdf8; --hit:#facc15; --border:#334155; --good:#22c55e; --bad:#f87171; }
    * { box-sizing: border-box; }
    body { margin:0; font-family: Inter, ui-sans-serif, system-ui, -apple-system, Segoe UI, sans-serif; background:linear-gradient(135deg,#020617,#111827 50%,#172554); color:var(--text); }
    header { padding:32px 24px 20px; border-bottom:1px solid var(--border); background:rgba(15,23,42,.78); backdrop-filter: blur(10px); position:sticky; top:0; z-index:2; }
    h1 { margin:0 0 8px; font-size:28px; }
    .summary { display:flex; flex-wrap:wrap; gap:12px; margin-top:18px; }
    .pill { padding:10px 14px; border:1px solid var(--border); border-radius:999px; background:rgba(31,41,55,.75); color:var(--muted); }
    .layout { max-width:1360px; margin:0 auto; padding:24px; display:grid; grid-template-columns:280px 1fr; gap:20px; }
    aside { align-self:start; position:sticky; top:142px; max-height:calc(100vh - 164px); display:flex; flex-direction:column; border:1px solid var(--border); border-radius:20px; background:rgba(17,24,39,.82); padding:16px; }
    input { width:100%; border:1px solid var(--border); border-radius:12px; padding:12px 14px; background:rgba(2,6,23,.8); color:var(--text); outline:none; }
    .filters { display:flex; flex-wrap:wrap; align-content:flex-start; gap:8px; margin-top:14px; overflow-y:auto; overflow-x:hidden; padding-right:4px; }
    .filter { cursor:pointer; border:1px solid var(--border); border-radius:999px; padding:7px 10px; background:rgba(30,41,59,.9); color:var(--text); font-size:12px; }
    .filter.active { border-color:var(--accent); color:#e0f2fe; background:#075985; }
    main { min-width:0; }
    .source { margin:0 0 24px; border:1px solid var(--border); border-radius:20px; background:rgba(17,24,39,.82); overflow:hidden; box-shadow:0 18px 40px rgba(0,0,0,.25); }
    .source-head { padding:18px 20px; background:rgba(30,41,59,.65); display:flex; gap:12px; justify-content:space-between; align-items:flex-start; }
    .source-head a { color:var(--accent); word-break:break-all; text-decoration:none; }
    .badge { white-space:nowrap; border-radius:999px; padding:6px 10px; background:#075985; color:#e0f2fe; font-size:12px; }
    .finding { padding:18px 20px; border-top:1px solid var(--border); }
    .finding h3 { margin:0 0 10px; font-size:16px; color:#bae6fd; }
    .finding h3 button { border:0; padding:0; background:transparent; color:inherit; font:inherit; cursor:pointer; }
    .match { display:inline-block; max-width:100%; overflow-wrap:anywhere; margin:0 0 12px; padding:8px 10px; border-radius:10px; background:rgba(250,204,21,.14); color:#fde68a; font-family:ui-monospace, SFMono-Regular, Consolas, monospace; }
    pre { white-space:pre-wrap; overflow-wrap:anywhere; margin:0; padding:14px; border-radius:14px; border:1px solid var(--border); background:rgba(2,6,23,.65); color:#cbd5e1; }
    mark { background:var(--hit); color:#111827; padding:0 2px; border-radius:3px; }
    .empty { padding:36px; border:1px dashed var(--border); border-radius:18px; color:var(--muted); text-align:center; }
    .float-actions { position:fixed; right:18px; bottom:18px; display:flex; flex-direction:column; gap:10px; z-index:5; }
    .float-actions button { cursor:pointer; border:1px solid var(--border); border-radius:999px; padding:10px 14px; color:#e0f2fe; background:#075985; box-shadow:0 12px 30px rgba(0,0,0,.35); }
    .hidden { display:none !important; }
    footer { color:var(--muted); text-align:center; padding:20px 0 34px; }
    footer a { color:var(--accent); }
    @media (max-width: 900px) { .layout { grid-template-columns:1fr; } aside { position:static; } }
  </style>
</head>
<body>
  <header>
    <h1>SecretFinder-pro v1 Report</h1>
    <div>Generated at {{ generated_at }} by <a href="{{ repository_url }}" target="_blank" rel="noreferrer">{{ author }}</a></div>
    <div class="summary">
      <div class="pill">Initial Inputs: {{ initial_count }}</div>
      <div class="pill">Extracted Links: {{ extracted_count }}</div>
      <div class="pill">Scanned Sources: {{ source_count }}</div>
      <div class="pill">Findings: {{ finding_count }}</div>
      <div class="pill">Configurations: {{ config_count }}</div>
      <div class="pill">Errors: {{ error_count }}</div>
    </div>
  </header>
  <div class="layout">
    <aside>
      <input id="sourceSearch" placeholder="Search URL or filename..." autocomplete="off">
      <div class="filters" id="configFilters">{{ config_filters }}</div>
    </aside>
    <main id="reportContent">{{ content }}</main>
  </div>
  <div class="float-actions"><button id="pinTop">Top</button><button id="pinBottom">Bottom</button></div>
  <footer>SecretFinder-pro v1 by <a href="{{ repository_url }}" target="_blank" rel="noreferrer">{{ author }}</a></footer>
  <script>
    const search = document.getElementById('sourceSearch');
    const filters = [...document.querySelectorAll('.filter')];
    const container = document.getElementById('reportContent');
    const pinTop = document.getElementById('pinTop');
    const pinBottom = document.getElementById('pinBottom');
    let activeConfig = '';
    function sources() { return [...document.querySelectorAll('.source')]; }
    function applyFilters() {
      const needle = search.value.trim().toLowerCase();
      sources().forEach(source => {
        const sourceText = source.dataset.source.toLowerCase();
        const configText = source.dataset.configs;
        const matchesSource = !needle || sourceText.includes(needle);
        const matchesConfig = !activeConfig || configText.split(',').includes(activeConfig);
        source.classList.toggle('hidden', !(matchesSource && matchesConfig));
        source.querySelectorAll('.finding').forEach(finding => {
          finding.classList.toggle('hidden', activeConfig && finding.dataset.config !== activeConfig);
        });
      });
    }
    function pinConfig(position) {
      if (!activeConfig) return false;
      const matchedSources = sources().filter(source => source.dataset.configs.split(',').includes(activeConfig));
      const ordered = position === 'bottom' ? matchedSources.reverse() : matchedSources;
      ordered.forEach(source => position === 'bottom' ? container.appendChild(source) : container.prepend(source));
      sources().forEach(source => {
        const findings = [...source.querySelectorAll('.finding')].filter(finding => finding.dataset.config === activeConfig);
        const targetOrder = position === 'bottom' ? findings.reverse() : findings;
        targetOrder.forEach(finding => position === 'bottom' ? source.appendChild(finding) : source.insertBefore(finding, source.children[1] || null));
      });
      return true;
    }
    function jump(position) {
      pinConfig(position);
      window.scrollTo({ top: position === 'bottom' ? document.body.scrollHeight : 0, behavior: 'smooth' });
    }
    function selectConfig(config) {
      activeConfig = config === activeConfig ? '' : config;
      filters.forEach(item => item.classList.toggle('active', item.dataset.config === activeConfig));
      applyFilters();
      pinConfig('top');
    }
    search.addEventListener('input', applyFilters);
    filters.forEach(button => button.addEventListener('click', () => selectConfig(button.dataset.config)));
    document.querySelectorAll('.config-jump').forEach(button => button.addEventListener('click', () => selectConfig(button.dataset.config)));
    pinTop.addEventListener('click', () => jump('top'));
    pinBottom.addEventListener('click', () => jump('bottom'));
  </script>
</body>
</html>
"""


@dataclass(frozen=True)
class Source:
    location: str
    kind: str = "url"
    content: str | None = None
    depth: int = 0


@dataclass
class Finding:
    name: str
    matched: str
    contexts: list[str] = field(default_factory=list)


@dataclass
class ScanResult:
    source: str
    findings: list[Finding] = field(default_factory=list)
    error: str | None = None
    status_code: int | None = None
    content_type: str = ""
    elapsed: float = 0.0
    response_size: int = 0


@dataclass
class ScanStats:
    initial_count: int = 0
    extracted_count: int = 0


class Colors:
    RESET = "\033[0m"
    RED = "\033[31m"
    GREEN = "\033[32m"
    YELLOW = "\033[33m"
    BLUE = "\033[34m"
    MAGENTA = "\033[35m"
    CYAN = "\033[36m"
    DIM = "\033[2m"
    BOLD = "\033[1m"


class ProgressPrinter:
    def __init__(self, enabled: bool, color_enabled: bool) -> None:
        self.enabled = enabled
        self.color_enabled = color_enabled

    def update(self, completed: int, total: int, initial: int, extracted: int, scanning: int) -> None:
        if not self.enabled:
            return
        percent = int((completed / total) * 100) if total else 100
        width = 24
        filled = int(width * percent / 100)
        bar = "#" * filled + "-" * (width - filled)
        message = (
            f"[{bar}] {percent:3d}% | input:{initial} extracted:{extracted} "
            f"scanning:{scanning} done:{completed}/{total}"
        )
        sys.stdout.write("\r" + colorize(message.ljust(110), Colors.BOLD + Colors.CYAN, self.color_enabled))
        sys.stdout.flush()

    def finish(self) -> None:
        if self.enabled:
            sys.stdout.write("\n")
            sys.stdout.flush()


def colorize(text: str, color: str, enabled: bool) -> str:
    if not enabled:
        return text
    return f"{color}{text}{Colors.RESET}"


def confirm_interrupt() -> bool:
    try:
        answer = input("\nCtrl+C detected. Stop SecretFinder-pro? [y/N]: ").strip().lower()
    except EOFError:
        return True
    return answer in {"y", "yes"}


def is_url(value: str) -> bool:
    return value.startswith(("http://", "https://", "ftp://", "ftps://", "file://"))


def normalize_input_line(line: str) -> str | None:
    line = line.strip()
    if not line or line.startswith("#"):
        return None
    if line.startswith("view-source:"):
        return line[len("view-source:") :]
    return line


def parse_headers(raw_headers: str) -> dict[str, str]:
    headers: dict[str, str] = {}
    for raw_line in raw_headers.replace("\\n", "\n").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if ":" not in line:
            raise ValueError(f"Invalid header: {line}")
        name, value = line.split(":", 1)
        headers[name.strip()] = value.strip()
    return headers


def build_headers(args: argparse.Namespace) -> dict[str, str]:
    headers = {
        "User-Agent": random.choice(RANDOM_USER_AGENTS) if args.random_ua else DEFAULT_USER_AGENT,
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,application/javascript,text/javascript,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.8",
        "Accept-Encoding": "gzip, deflate",
    }
    if args.cookie:
        headers["Cookie"] = args.cookie
    if args.headers:
        headers.update(parse_headers(args.headers))
    return headers


def get_session() -> requests.Session:
    session = getattr(THREAD_LOCAL, "session", None)
    if session is None:
        session = requests.Session()
        THREAD_LOCAL.session = session
    return session


def read_local_text(path_or_url: str) -> str:
    if path_or_url.startswith("file://"):
        parsed = urllib.parse.urlparse(path_or_url)
        path = urllib.parse.unquote(parsed.path)
        if os.name == "nt" and path.startswith("/") and re.match(r"/[A-Za-z]:", path):
            path = path[1:]
        return Path(path).read_text(encoding="utf-8", errors="replace")
    return Path(path_or_url).read_text(encoding="utf-8", errors="replace")


def parse_burp_export(path: str) -> list[Source]:
    try:
        root = ET.fromstring(Path(path).read_text(encoding="utf-8", errors="replace"))
    except Exception as exc:
        raise ValueError(f"Unable to parse Burp XML: {exc}") from exc

    sources: list[Source] = []
    for item in root:
        response = item.find("response")
        url = item.find("url")
        if response is None or url is None or not response.text:
            continue
        content = base64.b64decode(response.text).decode("utf-8", "replace")
        sources.append(Source(location=url.text or "burp-response", kind="burp", content=content))
    return sources


def parse_input(value: str, args: argparse.Namespace) -> list[Source]:
    if args.burp:
        return parse_burp_export(value)

    if value.startswith("view-source:"):
        return [Source(location=value[len("view-source:") :])]

    if is_url(value):
        return [Source(location=value)]

    if "*" in value:
        matches = [Path(path) for path in sorted(glob.glob(value))]
        if not matches:
            raise ValueError("Input wildcard did not match any files")
        return [Source(location=str(path.resolve()), kind="file") for path in matches if path.is_file()]

    input_path = Path(value)
    if not input_path.exists():
        raise ValueError("Input file could not be found, or URL is missing http/https")

    if input_path.is_file():
        lines = [normalize_input_line(line) for line in input_path.read_text(encoding="utf-8", errors="replace").splitlines()]
        entries = [line for line in lines if line]
        list_suffixes = {".txt", ".list", ".urls"}
        if entries and (all(is_url(line) for line in entries) or input_path.suffix.lower() in list_suffixes):
            sources: list[Source] = []
            for entry in entries:
                if is_url(entry):
                    sources.append(Source(location=entry))
                elif Path(entry).exists():
                    sources.append(Source(location=str(Path(entry).resolve()), kind="file"))
                else:
                    raise ValueError(f"URL-list entry is neither a URL nor an existing local path: {entry}")
            return sources
        return [Source(location=str(input_path.resolve()), kind="file")]

    raise ValueError("Input must be a URL, file, URL list, Burp XML, or wildcard")


def fetch_with_retries(source: Source, args: argparse.Namespace) -> tuple[str, int | None, str]:
    if source.content is not None:
        return source.content, None, "burp/exported"
    if source.kind == "file" or source.location.startswith("file://"):
        return read_local_text(source.location), None, "local/file"

    headers = build_headers(args)
    proxies = {"http": args.proxy, "https": args.proxy} if args.proxy else None
    last_error: Exception | None = None

    for attempt in range(args.retries + 1):
        try:
            response = get_session().get(
                source.location,
                headers=headers,
                proxies=proxies,
                timeout=args.timeout,
                verify=False,
                stream=args.max_response_bytes > 0,
            )
            response.raise_for_status()
            if args.max_response_bytes > 0:
                raw = response.raw.read(args.max_response_bytes + 1, decode_content=True)
                if len(raw) > args.max_response_bytes:
                    raw = raw[: args.max_response_bytes]
                encoding = response.encoding or response.apparent_encoding or "utf-8"
                content = raw.decode(encoding, "replace")
            else:
                content = response.text
            status_code = response.status_code
            content_type = response.headers.get("content-type", "")
            response.close()
            return content, status_code, content_type
        except requests.RequestException as exc:
            last_error = exc
            if attempt < args.retries:
                time.sleep(min(2**attempt, 5))

    raise RuntimeError(str(last_error))


def same_origin(base_url: str, candidate_url: str) -> bool:
    base = urllib.parse.urlparse(base_url)
    candidate = urllib.parse.urlparse(candidate_url)
    return (base.scheme, base.netloc) == (candidate.scheme, candidate.netloc)


def should_beautify(content: str, mode: str, beautify: bool) -> str:
    if not beautify or (mode != "html" and mode != "detailed"):
        return content
    if len(content) > 1_000_000:
        return content.replace(";", ";\n").replace(",", ",\n")
    if jsbeautifier is None:
        return content.replace(";", ";\n").replace(",", ",\n")
    return jsbeautifier.beautify(content)


def extract_context(content: str, start: int, end: int, window: int = 100) -> str:
    left = max(0, start - window)
    right = min(len(content), end + window)
    snippet = content[left:right].replace("\r", "")
    return snippet.strip()


def compile_patterns(custom_regex: str | None) -> dict[str, re.Pattern[str]]:
    patterns = dict(PATTERNS)
    if custom_regex:
        re.compile(custom_regex)
        patterns["custom_regex"] = custom_regex
    generic_names = {
        "authorization_api",
        "generic_secret",
        "generic_password",
        "generic_token",
        "license_key",
        "deepseek_api_key",
    }
    ordered_names = [name for name in patterns if name not in generic_names]
    ordered_names.extend(name for name in patterns if name in generic_names)
    return {name: re.compile(patterns[name], re.IGNORECASE | re.MULTILINE) for name in ordered_names}


def candidate_value(matched: str) -> str:
    parts = re.split(r"[:=]\s*", matched, maxsplit=1)
    value = parts[-1].strip().strip("'\"` ,;)")
    return value


def has_low_variety(value: str) -> bool:
    compact = re.sub(r"[^A-Za-z0-9]", "", value)
    if len(compact) < 8:
        return True
    return len(set(compact.lower())) <= 3


def is_noisy_finding(name: str, matched: str) -> bool:
    value = candidate_value(matched)
    lowered = value.lower()
    noisy_values = {
        "password",
        "passwd",
        "changeme",
        "change_me",
        "example",
        "example123",
        "test",
        "test123",
        "admin",
        "administrator",
        "undefined",
        "null",
        "none",
        "false",
        "true",
        "123456",
        "12345678",
        "qwerty",
    }
    if lowered in noisy_values or "example.com" in lowered:
        return True
    if name.startswith("generic_") and (has_low_variety(value) or len(value) < 6):
        return True
    if name in {"windows_product_key", "license_key"} and has_low_variety(value):
        return True
    return False


def parse_findings(content: str, patterns: dict[str, re.Pattern[str]], args: argparse.Namespace, no_dup: bool = True) -> list[Finding]:
    mode = "detailed" if args.view == "detailed" else "simple"
    scan_content = should_beautify(content, mode, args.beautify)
    findings: list[Finding] = []
    seen: set[str] = set()
    seen_values: set[str] = set()

    for name, pattern in patterns.items():
        for match in pattern.finditer(scan_content):
            matched = match.group(0)
            if is_noisy_finding(name, matched):
                continue
            value = candidate_value(matched)
            dedupe_key = value.lower() if len(value) >= 8 else matched.lower()
            if no_dup and (matched in seen or dedupe_key in seen_values):
                continue
            seen.add(matched)
            seen_values.add(dedupe_key)
            findings.append(
                Finding(
                    name=name,
                    matched=matched,
                    contexts=[extract_context(scan_content, match.start(), match.end(), args.context_window)],
                )
            )
    return findings


def looks_like_html(content: str, content_type: str) -> bool:
    lowered = content[:1000].lower()
    return "text/html" in content_type.lower() or "<html" in lowered or "<script" in lowered


def looks_like_javascript_url(url: str) -> bool:
    path = urllib.parse.urlparse(url).path.lower()
    return path.endswith((".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx"))


def looks_like_json_url(url: str) -> bool:
    path = urllib.parse.urlparse(url).path.lower()
    return path.endswith((".json", ".json5", ".map"))


def is_direct_script_or_json(url: str) -> bool:
    return looks_like_javascript_url(url) or looks_like_json_url(url)


def source_href(source: str) -> str:
    if is_url(source):
        return source
    return Path(source).resolve().as_uri()


def unique_ordered(values: Iterable[str]) -> list[str]:
    seen: set[str] = set()
    output: list[str] = []
    for value in values:
        if value and value not in seen:
            seen.add(value)
            output.append(value)
    return output


def extract_associated_assets(content: str, base_url: str, args: argparse.Namespace) -> list[str]:
    urls: list[str] = []

    try:
        if html is None:
            raise RuntimeError("lxml is not available")
        doc = html.fromstring(content)
        for element in doc.xpath("//script[@src] | //link[@href] | //a[@href]"):
            raw = element.get("src") or element.get("href")
            if raw:
                resolved = urllib.parse.urljoin(base_url, raw)
                if is_direct_script_or_json(resolved) or element.tag == "script":
                    urls.append(resolved)
    except Exception:
        pass

    for match in ASSET_URL_RE.finditer(content):
        urls.append(urllib.parse.urljoin(base_url, match.group("url")))

    urls = unique_ordered(urls)

    if args.same_origin_only:
        urls = [url for url in urls if same_origin(base_url, url)]

    if args.ignore:
        ignored = [item.strip() for item in args.ignore.split(";") if item.strip()]
        urls = [url for url in urls if not any(token in url for token in ignored)]
    if args.only:
        allowed = [item.strip() for item in args.only.split(";") if item.strip()]
        urls = [url for url in urls if any(token in url for token in allowed)]
    return urls


def scan_single_source(source: Source, args: argparse.Namespace, patterns: dict[str, re.Pattern[str]]) -> tuple[ScanResult, list[Source]]:
    started = time.perf_counter()
    result = ScanResult(source=source.location)
    children: list[Source] = []
    try:
        content, status_code, content_type = fetch_with_retries(source, args)
        result.status_code = status_code
        result.content_type = content_type
        result.response_size = len(content.encode("utf-8", "replace"))
        result.findings = parse_findings(content, patterns, args)
        should_extract = source.depth < args.max_depth and (
            args.extract or not is_direct_script_or_json(source.location) or looks_like_html(content, content_type)
        )
        if source.kind == "url" and should_extract:
            children = [Source(location=url, depth=source.depth + 1) for url in extract_associated_assets(content, source.location, args)]
    except Exception as exc:
        result.error = str(exc)
    finally:
        result.elapsed = time.perf_counter() - started
    return result, children


def run_scan(initial_sources: list[Source], args: argparse.Namespace, patterns: dict[str, re.Pattern[str]]) -> tuple[list[ScanResult], ScanStats]:
    results: list[ScanResult] = []
    queue = list(initial_sources)
    seen = {source.location for source in queue}
    completed = 0
    stats = ScanStats(initial_count=len(initial_sources))
    progress = ProgressPrinter(args.progress, not args.no_color)
    progress.update(completed, len(queue), stats.initial_count, stats.extracted_count, len(queue))

    index = 0
    max_pending = max(args.threads, args.batch_size)
    pending: set[concurrent.futures.Future[tuple[ScanResult, list[Source]]]] = set()

    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, args.threads)) as executor:
        while index < len(queue) or pending:
            while index < len(queue) and len(pending) < max_pending:
                pending.add(executor.submit(scan_single_source, queue[index], args, patterns))
                index += 1

            if not pending:
                continue

            done, pending = concurrent.futures.wait(pending, return_when=concurrent.futures.FIRST_COMPLETED)
            for future in done:
                result, children = future.result()
                completed += 1
                results.append(result)
                for child in children:
                    if args.max_extracted_urls and stats.extracted_count >= args.max_extracted_urls:
                        break
                    if child.location not in seen:
                        seen.add(child.location)
                        queue.append(child)
                        stats.extracted_count += 1
                progress.update(
                    completed,
                    len(queue),
                    stats.initial_count,
                    stats.extracted_count,
                    max(len(queue) - completed, 0),
                )
    progress.finish()
    return results, stats


def print_terminal_results(results: list[ScanResult], args: argparse.Namespace) -> None:
    use_color = not args.no_color
    for result in results:
        if result.error:
            print(colorize(f"[error] {result.source} -> {result.error}", Colors.RED, use_color))
            continue

        if not result.findings:
            if args.verbose:
                print(colorize(f"[clean] {result.source}", Colors.DIM, use_color))
            continue

        header = f"[+] {result.source} ({len(result.findings)} finding{'s' if len(result.findings) != 1 else ''})"
        print(colorize(header, Colors.GREEN, use_color))
        for finding in result.findings:
            label = colorize(finding.name, Colors.YELLOW, use_color)
            matched_value = finding.matched if args.show_secrets else mask_secret(finding.matched)
            matched = colorize(matched_value, Colors.MAGENTA, use_color)
            print(f"  {label} -> {matched}")
            if args.view == "detailed":
                for context in finding.contexts[:3]:
                    compact = " ".join(context.split())
                    print(colorize(f"    {compact}", Colors.DIM, use_color))


def highlight_context(context: str, matched: str) -> str:
    escaped = html_escape.escape(context)
    escaped_match = html_escape.escape(matched)
    return escaped.replace(escaped_match, f"<mark>{escaped_match}</mark>")


def mask_secret(value: str, visible: int = 4) -> str:
    if len(value) <= visible * 2:
        return "*" * len(value)
    return f"{value[:visible]}{'*' * min(len(value) - visible * 2, 24)}{value[-visible:]}"


def display_match(value: str, args: argparse.Namespace) -> str:
    return value if args.show_secrets else mask_secret(value)


def display_context(context: str, matched: str, args: argparse.Namespace) -> tuple[str, str]:
    if args.show_secrets:
        return context, matched
    masked = mask_secret(matched)
    return context.replace(matched, masked), masked


def config_label(name: str) -> str:
    return name.replace("_", " ").title()


def minify_html(document: str) -> str:
    pre_blocks: list[str] = []

    def keep_pre(match: re.Match[str]) -> str:
        pre_blocks.append(match.group(0))
        return f"@@SFPRE{len(pre_blocks) - 1}@@"

    document = re.sub(r"<pre\b[^>]*>.*?</pre>", keep_pre, document, flags=re.DOTALL | re.IGNORECASE)
    document = re.sub(r">\s+<", "><", document)
    document = re.sub(r"[ \t]{2,}", " ", document)
    for index, block in enumerate(pre_blocks):
        document = document.replace(f"@@SFPRE{index}@@", block)
    return document.strip()


def render_html_report(results: list[ScanResult], stats: ScanStats, args: argparse.Namespace) -> str:
    sections: list[str] = []
    config_names = sorted({finding.name for result in results for finding in result.findings})
    config_filters = '<button class="filter" data-config="">All</button>' + "".join(
        f'<button class="filter" data-config="{html_escape.escape(name)}">{html_escape.escape(config_label(name))}</button>'
        for name in config_names
    )

    for result in results:
        source = html_escape.escape(result.source)
        href = html_escape.escape(source_href(result.source))
        if result.error:
            sections.append(
                f'<section class="source" data-source="{source}" data-configs=""><div class="source-head"><a href="{href}" target="_blank" rel="noreferrer">{source}</a>'
                f'<span class="badge">error</span></div><div class="finding"><pre>{html_escape.escape(result.error)}</pre></div></section>'
            )
            continue
        if not result.findings:
            continue
        findings_html: list[str] = []
        for finding in result.findings:
            shown_contexts = []
            for context in finding.contexts[: args.max_contexts]:
                safe_context, safe_match = display_context(context, finding.matched, args)
                shown_contexts.append(f"<pre>{highlight_context(safe_context, safe_match)}</pre>")
            contexts = "".join(
                shown_contexts
            )
            findings_html.append(
                f'<div class="finding" data-config="{html_escape.escape(finding.name)}"><h3><button class="config-jump" data-config="{html_escape.escape(finding.name)}">{html_escape.escape(config_label(finding.name))}</button></h3>'
                f'<div class="match">{html_escape.escape(display_match(finding.matched, args))}</div>{contexts}</div>'
            )
        configs = ",".join(sorted({finding.name for finding in result.findings}))
        sections.append(
            f'<section class="source" data-source="{source}" data-configs="{html_escape.escape(configs)}"><div class="source-head"><a href="{href}" target="_blank" rel="noreferrer">{source}</a>'
            f'<span class="badge">{len(result.findings)} findings</span></div>{"".join(findings_html)}</section>'
        )

    content = "".join(sections) if sections else '<div class="empty">No findings discovered.</div>'
    document = (
        HTML_TEMPLATE.replace("{{ generated_at }}", time.strftime("%Y-%m-%d %H:%M:%S"))
        .replace("{{ author }}", html_escape.escape(AUTHOR))
        .replace("{{ repository_url }}", html_escape.escape(REPOSITORY_URL))
        .replace("{{ initial_count }}", str(stats.initial_count))
        .replace("{{ extracted_count }}", str(stats.extracted_count))
        .replace("{{ source_count }}", str(len(results)))
        .replace("{{ finding_count }}", str(sum(len(result.findings) for result in results)))
        .replace("{{ config_count }}", str(len(config_names)))
        .replace("{{ error_count }}", str(sum(1 for result in results if result.error)))
        .replace("{{ config_filters }}", config_filters)
        .replace("{{ content }}", content)
    )
    return minify_html(document) if not args.no_report_minify else document


def save_html_report(results: list[ScanResult], stats: ScanStats, args: argparse.Namespace, output: str) -> Path:
    output_path = Path(output).resolve()
    output_path.write_text(render_html_report(results, stats, args), encoding="utf-8")
    return output_path


def save_jsonl_results(results: list[ScanResult], args: argparse.Namespace, output: str) -> Path:
    output_path = Path(output).resolve()
    with output_path.open("w", encoding="utf-8") as handle:
        for result in results:
            for finding in result.findings:
                contexts = []
                for context in finding.contexts[: args.max_contexts]:
                    safe_context, _ = display_context(context, finding.matched, args)
                    contexts.append(safe_context)
                record = {
                    "source": result.source,
                    "name": finding.name,
                    "matched": display_match(finding.matched, args),
                    "contexts": contexts,
                    "status_code": result.status_code,
                    "content_type": result.content_type,
                    "elapsed": round(result.elapsed, 4),
                    "response_size": result.response_size,
                }
                handle.write(json.dumps(record, ensure_ascii=False) + "\n")
            if result.error:
                handle.write(
                    json.dumps(
                        {
                            "source": result.source,
                            "error": result.error,
                            "status_code": result.status_code,
                            "content_type": result.content_type,
                            "elapsed": round(result.elapsed, 4),
                        },
                        ensure_ascii=False,
                    )
                    + "\n"
                )
    return output_path


def strong_password(length: int = 24) -> str:
    alphabet = string.ascii_letters + string.digits + "!@#$%^&*()-_=+"
    while True:
        value = "".join(secrets.choice(alphabet) for _ in range(length))
        if all((any(c.islower() for c in value), any(c.isupper() for c in value), any(c.isdigit() for c in value), any(c in "!@#$%^&*()-_=+" for c in value))):
            return value


def serve_html_file(path: str, host: str, port: int, no_color: bool) -> None:
    html_path = Path(path).resolve()
    if not html_path.exists():
        raise ValueError(f"HTML file does not exist: {html_path}")

    username = f"user_{secrets.token_hex(4)}"
    password = strong_password()
    basic_token = base64.b64encode(f"{username}:{password}".encode()).decode()
    session_token = secrets.token_urlsafe(32)
    use_color = not no_color

    login_page = f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{PROJECT_NAME} {PROJECT_VERSION} Login</title><style>body{{margin:0;min-height:100vh;display:grid;place-items:center;background:linear-gradient(135deg,#020617,#0f172a,#172554);color:#e5e7eb;font-family:Inter,system-ui,sans-serif}}form{{width:min(420px,92vw);padding:28px;border:1px solid #334155;border-radius:22px;background:rgba(15,23,42,.9);box-shadow:0 24px 60px rgba(0,0,0,.35)}}h1{{margin:0 0 8px;font-size:26px}}p{{color:#94a3b8}}a{{color:#38bdf8}}input{{width:100%;margin:8px 0 14px;padding:12px 14px;border-radius:12px;border:1px solid #334155;background:#020617;color:#e5e7eb}}button{{width:100%;padding:12px 14px;border:0;border-radius:999px;background:#0284c7;color:#e0f2fe;font-weight:700;cursor:pointer}}.msg{{margin-top:10px;color:#fca5a5}}</style></head><body><form method="post" action="/login"><h1>SecretFinder Login Required</h1><p>Use the credentials printed in the terminal.</p><p>{PROJECT_NAME} {PROJECT_VERSION} by <a href="{REPOSITORY_URL}" target="_blank" rel="noreferrer">{AUTHOR}</a></p><input name="username" autocomplete="username" placeholder="Username" autofocus><input name="password" type="password" autocomplete="current-password" placeholder="Password"><button type="submit">Login</button>{{message}}</form></body></html>"""

    class SecretFinderHandler(http.server.BaseHTTPRequestHandler):
        def is_authenticated(self) -> bool:
            cookie = self.headers.get("Cookie", "")
            return (
                self.headers.get("Authorization") == f"Basic {basic_token}"
                or f"sfpro_session={session_token}" in cookie
            )

        def send_login(self, message: str = "") -> None:
            self.send_response(501)
            self.send_header("WWW-Authenticate", 'Basic realm="SecretFinder-pro Report"')
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            rendered = login_page.replace("{{message}}", f'<div class="msg">{html_escape.escape(message)}</div>' if message else "")
            self.wfile.write(rendered.encode("utf-8"))

        def do_GET(self) -> None:  # noqa: N802 - required by BaseHTTPRequestHandler
            if not self.is_authenticated():
                self.send_login()
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(html_path.read_bytes())

        def do_POST(self) -> None:  # noqa: N802 - required by BaseHTTPRequestHandler
            if self.path != "/login":
                self.send_response(404)
                self.end_headers()
                return
            length = int(self.headers.get("Content-Length", "0") or 0)
            body = self.rfile.read(min(length, 4096)).decode("utf-8", "replace")
            fields = urllib.parse.parse_qs(body)
            if fields.get("username", [""])[0] == username and fields.get("password", [""])[0] == password:
                self.send_response(303)
                self.send_header("Location", "/")
                self.send_header("Set-Cookie", f"sfpro_session={session_token}; HttpOnly; SameSite=Strict; Path=/")
                self.end_headers()
                return
            self.send_login("Invalid credentials")

        def log_message(self, fmt: str, *args: object) -> None:
            return

    server = http.server.ThreadingHTTPServer((host, port), SecretFinderHandler)
    url = f"http://{host}:{server.server_port}/"
    print(colorize(f"Serving: {html_path}", Colors.GREEN, use_color))
    print(colorize(f"URL: {url}", Colors.CYAN, use_color))
    print(colorize(f"Username: {username}", Colors.YELLOW, use_color))
    print(colorize(f"Password: {password}", Colors.YELLOW, use_color))
    try:
        while True:
            try:
                server.serve_forever()
            except KeyboardInterrupt:
                if confirm_interrupt():
                    print("\nServer stopped")
                    break
                print("Continuing server. Press Ctrl+C again to stop.")
    finally:
        server.server_close()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="SecretFinder-pro.py",
        description="Discover secrets and sensitive data in JS, JSON, URLs, URL lists, and Burp exports.",
    )
    parser.add_argument("-i", "--input", help="Input URL, local file, URL-list file, wildcard, or Burp XML")
    parser.add_argument("-e", "--extract", help="Extract associated JavaScript links from HTML pages", action="store_true")
    parser.add_argument("-o", "--output", help="Output file path, or 'cli' for terminal-only output", default="SecretFinder-pro-report.html")
    parser.add_argument("-r", "--regex", help="Add one custom regex pattern", action="store")
    parser.add_argument("-b", "--burp", help="Parse Burp exported XML file", action="store_true")
    parser.add_argument("-c", "--cookie", help="Add cookies for authenticated requests", default="")
    parser.add_argument("-g", "--ignore", help="Ignore JS URL if it contains provided string(s), separated by ';'", default="")
    parser.add_argument("-n", "--only", help="Only process JS URL if it contains provided string(s), separated by ';'", default="")
    parser.add_argument("-H", "--headers", help='Set headers, e.g. "Name:Value\\nName2:Value2"', default="")
    parser.add_argument("-p", "--proxy", help="Set proxy, e.g. http://127.0.0.1:8080", default="")
    parser.add_argument("-t", "--threads", help="Number of worker threads", type=int, default=5)
    parser.add_argument("--timeout", help="Connection timeout in seconds", type=float, default=15.0)
    parser.add_argument("--retries", help="Retry failed connections N times", type=int, default=0)
    parser.add_argument("--random-ua", help="Use a random User-Agent per request", action="store_true")
    parser.add_argument("--view", choices=("simple", "detailed"), default="detailed", help="Terminal/report context verbosity")
    parser.add_argument("--beautify", help="Beautify JS before matching; slower but nicer context", action="store_true")
    parser.add_argument("--show-secrets", help="Show full secret values in CLI, HTML, and JSONL output", action="store_true")
    parser.add_argument("--context-window", help="Characters of context retained around each match", type=int, default=100)
    parser.add_argument("--max-contexts", help="Maximum contexts rendered per finding in the HTML report", type=int, default=2)
    parser.add_argument("--batch-size", help="Maximum URLs scheduled per executor batch", type=int, default=100)
    parser.add_argument("--max-response-bytes", help="Maximum response bytes to read per URL; 0 means unlimited", type=int, default=0)
    parser.add_argument("--max-depth", help="Maximum recursive extraction depth", type=int, default=1)
    parser.add_argument("--max-extracted-urls", help="Maximum number of extracted URLs to enqueue; 0 means unlimited", type=int, default=0)
    parser.add_argument("--same-origin-only", help="Only enqueue extracted assets from the same origin as the source page", action="store_true")
    parser.add_argument("--output-jsonl", help="Write findings and errors as JSONL", default="")
    parser.add_argument("--no-report-minify", help="Disable HTML report minification", action="store_true")
    parser.add_argument("--no-color", help="Disable colored terminal output", action="store_true")
    parser.add_argument("--progress", help="Display real-time progress updates", action="store_true")
    parser.add_argument("--verbose", help="Show clean sources in terminal output", action="store_true")
    parser.add_argument("--serve", nargs="?", const="", help="Serve an HTML report locally; optionally specify the HTML file")
    parser.add_argument("--serve-host", default="127.0.0.1", help="Local report server bind IP")
    parser.add_argument("--serve-port", default=8000, type=int, help="Local report server port")
    return parser


def validate_args(args: argparse.Namespace) -> None:
    if args.threads < 1:
        raise ValueError("--threads must be >= 1")
    if args.timeout <= 0:
        raise ValueError("--timeout must be > 0")
    if args.retries < 0:
        raise ValueError("--retries must be >= 0")
    if args.context_window < 20:
        raise ValueError("--context-window must be >= 20")
    if args.max_contexts < 1:
        raise ValueError("--max-contexts must be >= 1")
    if args.batch_size < 1:
        raise ValueError("--batch-size must be >= 1")
    if args.max_response_bytes < 0:
        raise ValueError("--max-response-bytes must be >= 0")
    if args.max_depth < 0:
        raise ValueError("--max-depth must be >= 0")
    if args.max_extracted_urls < 0:
        raise ValueError("--max-extracted-urls must be >= 0")
    if not args.input and args.serve is None:
        raise ValueError("--input is required unless --serve is used")


def main() -> int:
    parser = build_parser()
    if len(sys.argv) == 1:
        print(BANNER)
        parser.print_help()
        return 0
    args = parser.parse_args()

    try:
        validate_args(args)
        print(colorize(BANNER, Colors.CYAN, not args.no_color))
        if args.serve is not None and not args.input:
            serve_html_file(args.serve or args.output, args.serve_host, args.serve_port, args.no_color)
            return 0

        patterns = compile_patterns(args.regex)
        sources = parse_input(args.input.rstrip("/") if args.input and args.input.endswith("/") else args.input, args)
        results, stats = run_scan(sources, args, patterns)

        if args.output == "cli":
            print_terminal_results(results, args)
        else:
            output_path = save_html_report(results, stats, args, args.output)
            print(colorize(f"HTML report saved: {output_path}", Colors.GREEN, not args.no_color))
            print_terminal_results(results, args)

        if args.output_jsonl:
            jsonl_path = save_jsonl_results(results, args, args.output_jsonl)
            print(colorize(f"JSONL results saved: {jsonl_path}", Colors.GREEN, not args.no_color))

        if args.serve is not None:
            serve_target = args.serve or args.output
            serve_html_file(serve_target, args.serve_host, args.serve_port, args.no_color)
        return 0
    except KeyboardInterrupt:
        if confirm_interrupt():
            print("Interrupted", file=sys.stderr)
            return 130
        print("Execution was interrupted before the current operation could safely resume.", file=sys.stderr)
        return 1
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
