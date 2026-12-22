"""Parse web access logs and recognise attack patterns in requests."""

import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from urllib.parse import unquote_plus

LINE = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] "(?P<request>(?:[^"\\]|\\.)*)" '
    r'(?P<status>\d{3}) (?P<size>\d+|-)'
    r'(?: "(?P<referer>(?:[^"\\]|\\.)*)" "(?P<agent>(?:[^"\\]|\\.)*)")?'
)

# (category, weight, pattern). Patterns run on the lower-cased, decoded target.
RULES = [
    ("sqli", 5, r"\bunion\b.{0,20}\bselect\b|\bor\b\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+|"
                r"\b(?:sleep|benchmark|pg_sleep|waitfor\s+delay)\b\s*[\('\"]|information_schema|"
                r"'\s*(?:or|and)\s+'|;\s*(?:drop|insert|update|delete)\s"),
    ("traversal", 5, r"(?:\.\.[/\\]){2,}|/etc/(?:passwd|shadow)|/proc/self/|win\.ini|boot\.ini"),
    ("rce", 8, r"[;|`]\s*(?:id|whoami|uname|wget|curl|bash|sh|nc|cat)\b|\$\((?:id|whoami|curl|wget)|"
               r"php://(?:input|filter)|allow_url_include|/bin/(?:ba)?sh|cmd\.exe"),
    ("log4shell", 10, r"\$\{(?:jndi|.{0,40}\$\{.{0,20}:-?j)"),
    ("xss", 3, r"<script|javascript:|on(?:error|load|mouseover|focus)\s*=|<svg|<iframe"),
    ("ssrf", 5, r"169\.254\.169\.254|metadata\.google\.internal|(?:=|url=)(?:gopher|dict|file)://"),
    ("sensitive-file", 3, r"/\.(?:env|git|svn|aws|ssh|htpasswd|ds_store)\b|/wp-config\.php|"
                          r"\.(?:bak|old|sql|swp)(?:$|\?)|/id_rsa|/server-status"),
    ("admin-probe", 1, r"/(?:wp-login\.php|xmlrpc\.php|phpmyadmin|pma|adminer|manager/html|"
                       r"actuator|solr/admin|cgi-bin/|boaform|hnap1)"),
]
COMPILED = [(name, weight, re.compile(rx)) for name, weight, rx in RULES]
SCANNERS = re.compile(
    r"sqlmap|nikto|nuclei|gobuster|dirbuster|feroxbuster|ffuf|wfuzz|masscan|zgrab|wpscan|"
    r"acunetix|nessus|openvas|nmap|hydra|arachni", re.I)


@dataclass
class Request:
    ip: str
    time: datetime
    method: str
    target: str
    status: int
    size: int
    referer: str = ""
    agent: str = ""


@dataclass
class Source:
    ip: str
    requests: int = 0
    errors: int = 0
    score: int = 0
    categories: Counter = field(default_factory=Counter)
    statuses: Counter = field(default_factory=Counter)
    first: datetime = None
    last: datetime = None
    answered: list = field(default_factory=list)
    samples: dict = field(default_factory=dict)
    bursts: list = field(default_factory=list)


def decode(text, rounds=3):
    """Undo nested URL encoding, a common way to hide a payload from filters."""
    for _ in range(rounds):
        nxt = unquote_plus(text, errors="replace")
        if nxt == text:
            break
        text = nxt
    return text


def parse(line):
    m = LINE.match(line)
    if not m:
        return None
    try:
        when = datetime.strptime(m["time"], "%d/%b/%Y:%H:%M:%S %z")
    except ValueError:
        return None
    parts = m["request"].split(" ")
    method, target = (parts[0], " ".join(parts[1:-1]) or parts[-1]) if len(parts) > 1 else ("-", m["request"])
    size = 0 if m["size"] == "-" else int(m["size"])
    return Request(m["ip"], when, method, target, int(m["status"]), size,
                   m["referer"] or "", m["agent"] or "")


def classify(req):
    """Return [(category, weight)] for one request."""
    hits = {}
    # Headers are attacker-controlled too: Log4Shell mostly arrived through them.
    target = decode(req.target).lower()
    headers = decode(req.agent + " " + req.referer).lower()
    for name, weight, rx in COMPILED:
        if rx.search(target) or (name in ("log4shell", "rce", "sqli") and rx.search(headers)):
            hits[name] = weight
    if SCANNERS.search(req.agent):
        hits["scanner-agent"] = 4
    return list(hits.items())


def analyse(lines, burst=20, window=60):
    """Group requests by client. Returns (sources, parsed, skipped)."""
    sources, errors_at = {}, defaultdict(list)
    parsed = skipped = 0
    for line in lines:
        if not line.strip():
            continue
        req = parse(line)
        if req is None:
            skipped += 1
            continue
        parsed += 1
        src = sources.setdefault(req.ip, Source(req.ip))
        src.requests += 1
        src.statuses[req.status] += 1
        src.first = min(src.first or req.time, req.time)
        src.last = max(src.last or req.time, req.time)
        if req.status in (401, 403, 404):
            src.errors += 1
            errors_at[req.ip].append(req.time)
        hits = classify(req)
        for name, weight in hits:
            src.categories[name] += 1
            src.score += weight
            src.samples.setdefault(name, req.target)
        payload = [n for n, _ in hits if n not in ("scanner-agent", "admin-probe")]
        if payload and 200 <= req.status < 300:
            src.answered.append((payload[0], req.status, req.size, req.target))
    for ip, times in errors_at.items():
        peak = peak_window(sorted(times), window)
        if peak >= burst:
            sources[ip].categories["error-burst"] = peak
            sources[ip].score += 5
    return sources, parsed, skipped


def peak_window(times, window):
    """Most events that fall inside any `window` seconds."""
    best = start = 0
    for end, now in enumerate(times):
        while (now - times[start]).total_seconds() > window:
            start += 1
        best = max(best, end - start + 1)
    return best
