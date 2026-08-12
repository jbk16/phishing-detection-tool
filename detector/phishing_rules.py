"""Rule-based phishing indicators and risk scoring logic."""
import ipaddress
import re
from urllib.parse import urlparse


RULES = {
    "urgent_language": {
        "label": "Urgent language",
        "points": 15,
        "terms": [
            "urgent",
            "act now",
            "immediate action required",
            "account suspended",
            "verify now",
        ],
    },
    "credential_request": {
        "label": "Credential request",
        "points": 25,
        "terms": [
            "password",
            "login",
            "username",
            "verify your account",
            "confirm your account",
        ],
    },
    "generic_greeting": {
        "label": "Generic greeting",
        "points": 10,
        "terms": ["dear customer", "dear user", "valued member"],
    },
    "personal_information": {
        "label": "Payment or personal information request",
        "points": 20,
        "terms": [
            "credit card",
            "bank account",
            "payment information",
            "social security",
            "personal information",
        ],
    },
    "threatening_language": {
        "label": "Threatening language",
        "points": 15,
        "terms": [
            "your account will be closed",
            "you will lose access",
            "final warning",
        ],
    },
    "reward_language": {
        "label": "Reward or prize language",
        "points": 10,
        "terms": ["you won", "claim your prize", "free gift"],
    },
}

SUSPICIOUS_URL_POINTS = 25
SHORTENED_URL_POINTS = 20
SHORTENER_DOMAINS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl"}
SUSPICIOUS_URL_WORDS = {
    "account",
    "banking",
    "confirm",
    "login",
    "password",
    "secure",
    "update",
    "verify",
}
URL_PATTERN = re.compile(
    r"""(?:(?:https?://|www\.)[^\s<>"']+|"""
    r"""(?:bit\.ly|tinyurl\.com|t\.co|goo\.gl)(?:/[^\s<>"']*)?)""",
    re.IGNORECASE,
)


def _find_matching_terms(email_text, terms):
    """Return configured phrases found in the email, ignoring case."""
    lowered_text = email_text.casefold()
    return [term for term in terms if term.casefold() in lowered_text]


def extract_urls(email_text):
    """Extract web URLs and remove punctuation commonly attached in prose."""
    trailing_punctuation = ".,;:!?)]}"
    return [
        match.group(0).rstrip(trailing_punctuation)
        for match in URL_PATTERN.finditer(email_text)
    ]


def _parsed_url(url):
    if not re.match(r"^[a-z][a-z0-9+.-]*://", url, re.IGNORECASE):
        url = f"http://{url}"
    return urlparse(url)


def _is_shortened_url(url):
    hostname = (_parsed_url(url).hostname or "").lower()
    return any(
        hostname == domain or hostname.endswith(f".{domain}")
        for domain in SHORTENER_DOMAINS
    )


def _has_ip_hostname(hostname):
    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        return False


def _suspicious_url_reasons(url):
    """Explain why a URL deserves the suspicious-link score."""
    parsed = _parsed_url(url)
    hostname = (parsed.hostname or "").lower()
    reasons = []

    if parsed.scheme.lower() == "http":
        reasons.append("uses unencrypted HTTP")
    if hostname and _has_ip_hostname(hostname):
        reasons.append("uses an IP address instead of a domain")
    if "xn--" in hostname:
        reasons.append("uses an internationalized/punycode domain")
    if parsed.username or parsed.password:
        reasons.append("contains misleading credentials before the domain")
    if hostname.count(".") >= 4:
        reasons.append("contains an unusually long subdomain chain")
    if _is_shortened_url(url):
        reasons.append("hides the destination behind a URL-shortening service")

    url_words = set(re.split(r"[^a-z0-9]+", f"{hostname}{parsed.path}".lower()))
    matched_words = sorted(SUSPICIOUS_URL_WORDS & url_words)
    if matched_words:
        reasons.append(f"contains sensitive wording ({', '.join(matched_words)})")

    return reasons


def get_risk_level(score):
    """Convert a numeric score into the project's three risk bands."""
    if score <= 29:
        return "Low Risk"
    if score <= 59:
        return "Medium Risk"
    return "High Risk"


def get_recommended_actions():
    """Return the standard safety guidance shown for every scan."""
    return [
        "Do not click suspicious links or download unexpected attachments.",
        "Verify the sender using an official website or trusted phone number.",
        "Do not enter passwords, payment details, or personal information.",
        "Report the email to IT or delete it if it remains suspicious.",
    ]


def analyze_email(email_text):
    """Analyze an email with deterministic rules; no AI or ML is used."""
    score = 0
    red_flags = []

    # A category scores once even if its wording appears several times.
    for rule in RULES.values():
        matches = _find_matching_terms(email_text, rule["terms"])
        if matches:
            score += rule["points"]
            red_flags.append(
                {
                    "name": rule["label"],
                    "points": rule["points"],
                    "evidence": ", ".join(matches),
                }
            )

    urls = extract_urls(email_text)
    suspicious_urls = []
    shortened_urls = []

    for url in urls:
        reasons = _suspicious_url_reasons(url)
        if reasons:
            suspicious_urls.append(f"{url} ({'; '.join(reasons)})")
        if _is_shortened_url(url):
            shortened_urls.append(url)

    if suspicious_urls:
        score += SUSPICIOUS_URL_POINTS
        red_flags.append(
            {
                "name": "Suspicious link or URL",
                "points": SUSPICIOUS_URL_POINTS,
                "evidence": "; ".join(suspicious_urls),
            }
        )

    if shortened_urls:
        score += SHORTENED_URL_POINTS
        red_flags.append(
            {
                "name": "Shortened URL",
                "points": SHORTENED_URL_POINTS,
                "evidence": ", ".join(shortened_urls),
            }
        )

    score = min(score, 100)
    return {
        "score": score,
        "risk_level": get_risk_level(score),
        "red_flags": red_flags,
        "recommended_actions": get_recommended_actions(),
    }
