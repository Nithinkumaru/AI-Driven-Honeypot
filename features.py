"""Behaviour features and attack signatures (the "User Activity" block of Figure 5.1).

Everything the discriminator looks at is defined here, so that training
(train_gan.py) and the live website (app.py) always use the same features.
"""
import re
from urllib.parse import unquote_plus

import numpy as np

# (feature name, value at which it saturates when scaled to 0..1)
FEATURES = [
    ("attempts_last_minute", 20),
    ("failed_last_10min", 15),
    ("distinct_usernames", 10),
    ("requests_per_minute", 60),
    ("seconds_on_form", 30),
    ("input_length", 100),
    ("special_char_ratio", 0.5),
    ("sql_signals", 4),
    ("xss_signals", 3),
    ("command_signals", 3),
    ("tool_user_agent", 1),
    ("missing_browser_headers", 1),
    ("hidden_field_filled", 1),
    ("missing_form_token", 1),
]
FEATURE_NAMES = [name for name, _ in FEATURES]


def _compile(*patterns):
    return [re.compile(p) for p in patterns]


# Patterns are matched against lower-cased, URL-decoded text (see normalize).
SQL_PATTERNS = _compile(
    r"['\"`]\s*\)*\s*\b(or|and)\b\s*['\"(]*\s*\w*['\"]?\s*(=|<|>|\blike\b)",   # ' OR '1'='1
    r"\b(or|and)\b\s+\d+\s*=\s*\d+",                                          # or 1=1
    r"['\"`]\s*\)*\s*\bor\b\s+true\b",
    r"['\"`]\s*\)*\s*(--(\s|$)|#\s*$)",                                       # admin'--
    r"\bunion\b(\s+all)?\s+\bselect\b",
    r"\bselect\b\s+(\*|[\w.]+(\s*,\s*[\w.]+)*)\s+\bfrom\b\s+\w+",
    r";\s*(drop|delete|insert|update|alter|create|truncate|shutdown|exec)\b",
    r"\b(drop|truncate)\s+table\b|\binsert\s+into\b|\bdelete\s+from\b",
    r"\b(sleep|benchmark|pg_sleep|load_file|extractvalue|updatexml)\s*\(|\bwaitfor\s+delay\b",
    r"\b(information_schema|sqlite_master|xp_cmdshell)\b|@@version",
    r"['\"`]\s*\)*\s*\border\s+by\s+\d+",
)
XSS_PATTERNS = _compile(
    r"<\s*/?\s*script\b",
    r"javascript\s*:",
    r"<[a-z][^>]*\bon[a-z]+\s*=",
    r"<\s*(iframe|svg|object|embed|img)\b",
    r"document\s*\.\s*cookie",
    r"\b(alert|prompt|confirm)\s*\(\s*(\d|'|\"|document)",
)
COMMAND_PATTERNS = _compile(
    r"\.\./|\.\.\\",
    r"/etc/(passwd|shadow)|c:\\windows|boot\.ini",
    r"[;|&]\s*(cat\s|ls\s+-|whoami\b|uname\s+-|wget\s|curl\s|nc\s+-|bash\s+-|powershell\b)",
    r"\$\(\s*(cat|ls|id|whoami|curl|wget|sh|bash)\b",
    r"`\s*(cat|ls|id|whoami|curl|wget)\b[^`]*`",
    r"\$\{jndi:",
)

ATTACK_TOOLS = re.compile(
    r"sqlmap|nikto|nmap|hydra|masscan|dirbuster|gobuster|wpscan|nuclei|zgrab|havij|acunetix", re.I)
SCRIPT_AGENTS = re.compile(
    r"curl|wget|python|go-http|java/|libwww|httpclient|scrapy|powershell|okhttp|bot\b|crawler|spider|headless",
    re.I)


def normalize(text):
    """Undo the usual tricks used to hide a payload before matching signatures."""
    text = str(text)[:2000]
    for _ in range(2):  # single and double URL encoding
        decoded = unquote_plus(text)
        if decoded == text:
            break
        text = decoded
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.S)  # UNION/**/SELECT
    return re.sub(r"\s+", " ", text).lower()


def count_signals(values, patterns):
    texts = [normalize(v) for v in values if v]
    return sum(1 for pattern in patterns if any(pattern.search(t) for t in texts))


def has_attack_signature(value):
    return any(count_signals([value], group) for group in (SQL_PATTERNS, XSS_PATTERNS, COMMAND_PATTERNS))


def extract_features(inputs, user_agent, headers, stats, seconds_on_form, form_token_ok, hidden_field):
    """Turn one request into the raw feature values (not yet scaled)."""
    values = [str(v) for v in inputs.values() if v]
    # Passwords may legitimately be full of symbols, so they are left out of the ratio.
    visible = "".join(str(v) for k, v in inputs.items() if v and k != "password")
    odd = len(re.sub(r"[A-Za-z0-9 ._@+\-]", "", visible))
    missing = [h for h in ("Accept-Language", "Referer") if not headers.get(h)]
    attack_tool = bool(ATTACK_TOOLS.search(user_agent))
    features = {
        "attempts_last_minute": stats.get("attempts_last_minute", 0),
        "failed_last_10min": stats.get("failed_last_10min", 0),
        "distinct_usernames": stats.get("distinct_usernames", 0),
        "requests_per_minute": stats.get("requests_per_minute", 0),
        "seconds_on_form": seconds_on_form if form_token_ok else 0.0,
        "input_length": max((len(v) for v in values), default=0),
        "special_char_ratio": odd / len(visible) if visible else 0.0,
        "sql_signals": count_signals(values, SQL_PATTERNS),
        "xss_signals": count_signals(values, XSS_PATTERNS),
        "command_signals": count_signals(values, COMMAND_PATTERNS),
        "tool_user_agent": int(attack_tool or not user_agent or bool(SCRIPT_AGENTS.search(user_agent))),
        "missing_browser_headers": len(missing) / 2,
        "hidden_field_filled": int(bool(hidden_field)),
        "missing_form_token": int(not form_token_ok),
        # used by the rules only, not by the neural network
        "attack_tool": int(attack_tool),
        "pattern_sessions": stats.get("pattern_sessions", 0),
    }
    return features


def vectorize(features):
    """Scale the features to 0..1 in a fixed order for the neural network."""
    return np.array(
        [min(max(float(features.get(name, 0)), 0.0), cap) / cap for name, cap in FEATURES],
        dtype=np.float32,
    )


def rule_score(features):
    """Fixed checks for well-known attacks. Returns (score 0..1, reasons)."""
    checks = [
        (features.get("hidden_field_filled"), 0.99, "hidden_field_bot"),
        (features.get("honeytoken"), 0.99, "honeytoken_used"),
        (features.get("sql_signals", 0) >= 1, 0.97, "sql_injection"),
        (features.get("xss_signals", 0) >= 1, 0.95, "cross_site_scripting"),
        (features.get("command_signals", 0) >= 1, 0.95, "command_or_path_injection"),
        (features.get("attack_tool"), 0.95, "attack_tool"),
        (features.get("failed_last_10min", 0) >= 8, 0.92, "brute_force"),
        (features.get("distinct_usernames", 0) >= 5, 0.90, "credential_stuffing"),
        (features.get("attempts_last_minute", 0) >= 10, 0.90, "request_flood"),
        (features.get("pattern_sessions", 0) >= 3, 0.85, "pattern_repetition"),
    ]
    hits = [(score, reason) for condition, score, reason in checks if condition]
    if not hits:
        return 0.0, []
    hits.sort(reverse=True)
    return hits[0][0], [reason for _, reason in hits]
