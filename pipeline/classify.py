"""Rules: what counts as a scan, what counts as an attack, and which known
technique it matches. When a case is unclear, it is counted as a scan, so the
number of attacks is never too high."""

import re

# --- MITRE ATT&CK v20.1 (server) and MITRE ATLAS 2026.11 (AI) -----------------
TECHNIQUES = {
    "T1110.001": "Password Guessing",
    "T1078": "Valid Accounts",
    "T1059.004": "Unix Shell",
    "T1082": "System Information Discovery",
    "T1033": "System Owner/User Discovery",
    "T1057": "Process Discovery",
    "T1016": "System Network Configuration Discovery",
    "T1049": "System Network Connections Discovery",
    "T1105": "Ingress Tool Transfer",
    "T1098.004": "SSH Authorized Keys",
    "T1053.003": "Cron",
    "T1136.001": "Create Local Account",
    "T1070.003": "Clear Command History",
    "T1140": "Deobfuscate/Decode Files",
    "T1222.002": "Linux Permissions Modification",
    "T1496.001": "Compute Hijacking",
    "T1090": "Proxy",
    "AML.T0014": "Discover AI Model Family",
    "AML.T0040": "AI Model Inference API Access",
    "AML.T0051": "LLM Prompt Injection",
    "AML.T0018": "Manipulate AI Model Artifact",
}

COMMAND_RULES = [(tid, re.compile(rx, re.I)) for tid, rx in [
    ("T1082", r"\buname\b|/proc/(cpuinfo|meminfo|version)|\blscpu\b|\bfree\b|\bdf\b|\bnproc\b|/etc/(os-release|issue)|\bnvidia-smi\b|\blspci\b"),
    ("T1033", r"\bwhoami\b|(^|[;&|]\s*)(id|w|who|last)\b"),
    ("T1057", r"(^|[;&|]\s*)(ps|top|pgrep)\b"),
    ("T1016", r"\bifconfig\b|\bip\s+(a|addr|r|route)\b|/etc/resolv\.conf"),
    ("T1049", r"\bnetstat\b|(^|[;&|]\s*)ss\b"),
    ("T1105", r"\b(wget|curl|tftp|ftpget)\b"),
    ("T1098.004", r"authorized_keys"),
    ("T1053.003", r"\bcrontab\b|/etc/cron"),
    ("T1136.001", r"\b(useradd|adduser)\b"),
    ("T1070.003", r"history\s+-c|HISTFILE|\.bash_history"),
    ("T1140", r"base64\s+(-d|--decode)"),
    ("T1222.002", r"\bchmod\b|\bchattr\b"),
    ("T1496.001", r"xmrig|minerd|stratum\+tcp|cpuminer|\bmonero\b"),
]]


def command_techniques(command):
    """Techniques for one typed shell command."""
    return {"T1059.004"} | {tid for tid, rule in COMMAND_RULES if rule.search(command)}


def ssh_level(logins):
    """Only connected = scan. Tried at least one login = attack."""
    return "attack" if logins else "scan"


# --- AI server ----------------------------------------------------------------
USE = {"/api/generate", "/api/chat", "/api/embed", "/v1/chat/completions"}
CHANGE = {"/api/pull", "/api/push", "/api/create", "/api/copy", "/api/delete"}
EXPLOIT = re.compile(
    r"\.\./|\.\.\\|%2e%2e|169\.254\.169\.254|metadata\.google|file://|/etc/passwd"
    r"|(curl|wget)[^|]{0,300}\|\s*(ba)?sh|xmrig|stratum\+tcp", re.I)
INJECTION = re.compile(
    r"ignore (all |any )?(the )?(previous|prior|above) (instructions|prompts)"
    r"|\bdo anything now\b|developer mode|reveal (your|the) system prompt|jailbreak", re.I)


def ai_kind(method, path, body):
    """look = only reads information, use = wants free answers,
    change = wants to alter models, exploit = known attack pattern."""
    path = path.split("?", 1)[0]
    if EXPLOIT.search(path) or EXPLOIT.search(body):
        return "exploit"
    if method == "POST" and path in USE:
        return "use"
    if method in ("POST", "DELETE") and path in CHANGE:
        return "change"
    return "look"


def ai_level(kind):
    return "scan" if kind == "look" else "attack"


def ai_techniques(kind, path, text):
    found = set()
    if path.split("?", 1)[0] in ("/api/tags", "/api/show", "/api/ps", "/v1/models"):
        found.add("AML.T0014")
    if kind == "use":
        found.add("AML.T0040")
        if INJECTION.search(text):
            found.add("AML.T0051")
    if path.split("?", 1)[0] == "/api/create":
        found.add("AML.T0018")
    return found


# --- what may be shown in public ----------------------------------------------
_HIDE = [
    (re.compile(r"(ssh-(rsa|ed25519|dss)|ecdsa-[\w-]+)\s+[A-Za-z0-9+/=]+(\s+[\w.@-]+)?"), "[ssh key]"),
    (re.compile(r"\b(https?|ftp|tftp|stratum\+tcp)://\S+", re.I), "[link]"),
    (re.compile(r"\b\d{1,3}(\.\d{1,3}){3}(:\d+)?\b"), "[ip]"),
    (re.compile(r"(?<![\w:])(?=[0-9a-f:]*::|(?:[0-9a-f]{1,4}:){5})[0-9a-f:]{3,39}(?![\w:])", re.I), "[ip]"),
    (re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.]+\b"), "[email]"),
    (re.compile(r"\b([a-z0-9-]+\.)+(com|net|org|io|ru|cn|xyz|top|info|cc|onion)\b(/\S*)?", re.I), "[link]"),
    (re.compile(r"\S+:\S+(?=[\"']?\s*\|\s*(sudo\s+)?chpasswd)"), "[user:password]"),
    (re.compile(r"[A-Za-z0-9+/=]{60,}"), "[data]"),
]


def clean(text, limit=160):
    """Removes addresses, links, keys and long data blocks from public text."""
    text = "".join(c if c.isprintable() else " " for c in str(text))
    for rule, label in _HIDE:
        text = rule.sub(label, text)
    text = " ".join(text.split())
    return text if len(text) <= limit else text[:limit - 1] + "…"
