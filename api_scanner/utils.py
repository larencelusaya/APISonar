"""
Utility functions for URL handling, domain parsing, and shared constants.
"""

import re
from urllib.parse import urlparse, urljoin, urlunparse, parse_qs
from typing import Optional

import tldextract


# ---------------------------------------------------------------------------
# Default HTTP Headers
# ---------------------------------------------------------------------------
DEFAULT_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/125.0.0.0 Safari/537.36"
)

DEFAULT_HEADERS = {
    "User-Agent": DEFAULT_USER_AGENT,
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
    "Accept-Encoding": "gzip, deflate, br",
    "Connection": "keep-alive",
}

# ---------------------------------------------------------------------------
# File Extension Exclusions  (static assets that are never API endpoints)
# ---------------------------------------------------------------------------
EXCLUDED_EXTENSIONS = frozenset({
    ".css", ".scss", ".less", ".sass",
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".bmp", ".webp", ".avif",
    ".woff", ".woff2", ".ttf", ".eot", ".otf",
    ".mp3", ".mp4", ".ogg", ".wav", ".webm", ".avi",
    ".pdf", ".doc", ".docx", ".xls", ".xlsx",
    ".zip", ".tar", ".gz", ".rar",
    ".map", ".br",
})

# File extensions considered as JavaScript sources
JS_EXTENSIONS = frozenset({".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx"})

# ---------------------------------------------------------------------------
# Common false-positive path patterns to filter out
# ---------------------------------------------------------------------------
FALSE_POSITIVE_PATTERNS = [
    re.compile(r"^data:"),
    re.compile(r"^blob:"),
    re.compile(r"^javascript:"),
    re.compile(r"^mailto:"),
    re.compile(r"^tel:"),
    re.compile(r"^#"),
    re.compile(r"^node_modules/"),
]

# Patterns that indicate noise, not a real endpoint
NOISE_RE = re.compile(r"[\s<>\\]|\\n")

# Minimum path length to consider
MIN_PATH_LENGTH = 3
# Maximum path length to consider (filter out noise)
MAX_PATH_LENGTH = 200


# ---------------------------------------------------------------------------
# Target Parsing
# ---------------------------------------------------------------------------
def parse_target(target):
    """
    Parse a target string into structured components.

    Handles:
      - Full URLs: https://example.com/path
      - Wildcard domains: *.example.com
      - Bare domains: example.com

    Returns a dict with keys:
      - base_url: The normalized base URL
      - domain: The registered domain
      - is_wildcard: Whether the target is a wildcard domain
      - scheme: http or https
      - original: The original target string
    """
    target = target.strip()
    is_wildcard = target.startswith("*.")

    clean_target = target.lstrip("*.")

    if not clean_target.startswith(("http://", "https://")):
        clean_target = "https://" + clean_target

    parsed = urlparse(clean_target)
    extracted = tldextract.extract(parsed.netloc or parsed.path)

    domain = extracted.registered_domain
    if not domain:
        domain = parsed.netloc or clean_target.split("/")[0]

    base_url = urlunparse((
        parsed.scheme or "https",
        parsed.netloc or domain,
        "", "", "", "",
    ))

    return {
        "base_url": base_url.rstrip("/"),
        "domain": domain,
        "is_wildcard": is_wildcard,
        "scheme": parsed.scheme or "https",
        "original": target,
    }


# ---------------------------------------------------------------------------
# URL Resolution & Normalization
# ---------------------------------------------------------------------------
def resolve_url(base, path):
    """Safely join a base URL and a relative/absolute path."""
    if not path:
        return base
    if path.startswith(("http://", "https://")):
        return path
    return urljoin(base.rstrip("/") + "/", path.lstrip("/"))


def normalize_endpoint(path):
    """
    Normalize an endpoint path for deduplication.
    Strips query strings, fragments, trailing slashes, and collapses
    dynamic route parameters into canonical placeholders.
    """
    path = path.split("?")[0].split("#")[0]
    path = re.sub(r"/{2,}", "/", path)
    if len(path) > 1:
        path = path.rstrip("/")
    path = re.sub(r"/\d+(?=/|$)", "/{id}", path)
    path = re.sub(r"/\[([^\]]+)\]", r"/{\1}", path)
    path = re.sub(r"/:([a-zA-Z_]\w*)", r"/{\1}", path)
    path = re.sub(r"/\$\{[^}]+\}", "/{param}", path)
    return path


# ---------------------------------------------------------------------------
# Endpoint Validation
# ---------------------------------------------------------------------------
def is_valid_endpoint(path):
    """
    Determine whether a discovered string looks like a plausible API endpoint.
    Filters out static assets, false positives, and noise.
    """
    if not path or not isinstance(path, str):
        return False

    path = path.strip()

    if len(path) < MIN_PATH_LENGTH or len(path) > MAX_PATH_LENGTH:
        return False

    # CRITICAL: Must start with / or http — this rejects ALL junk like:
    #   "_s=https://", "data-gtm-yt-inspected-https://",
    #   "dust.https://", "GTM-https://", "v=2&https://",
    #   ":https://...", "=https://...", "?https://...",
    #   "__https://...", "tag_exp=https://...", "vtp_https://..."
    if not path.startswith("/") and not path.startswith("http"):
        return False

    # Must contain a slash
    if "/" not in path:
        return False

    # For full URLs, delegate to stricter validator
    if path.startswith(("http://", "https://")):
        return is_valid_full_url(path)

    # Check against false-positive patterns
    for pattern in FALSE_POSITIVE_PATTERNS:
        if pattern.match(path):
            return False

    # Check noise indicators (whitespace, HTML tags, escape sequences)
    if NOISE_RE.search(path):
        return False

    # Exclude static asset extensions
    lower_path = path.lower().split("?")[0]
    for ext in EXCLUDED_EXTENSIONS:
        if lower_path.endswith(ext):
            return False

    # Path segments must be reasonable
    segments = [s for s in path.split("/") if s]
    if segments:
        # At least one segment must have 2+ alphanumeric chars
        has_real_segment = False
        for seg in segments:
            alnum = re.sub(r"[^a-zA-Z0-9]", "", seg)
            if len(alnum) >= 2:
                has_real_segment = True
                break
        if not has_real_segment:
            return False

    # Reject paths that look like CSS selectors
    if path.startswith(":") or ":nth-" in path or ":hover" in path:
        return False

    # Reject paths starting with ~ (tilde imports in bundlers)
    if path.startswith("~/") and not path.startswith("~/api"):
        # Allow ~/api paths but reject ~/gtag etc.
        pass


    # Reject relative paths embedding a protocol scheme (noise from GTM etc)
    if "://" in path:
        return False

    # Reject paths with semicolons (JS fragments, not real paths)
    if ";" in path:
        return False

    # Reject paths ending with special chars
    if path[-1] in (":", "=", "?"):
        return False

    return True


def is_valid_full_url(url):
    """
    Validate that a full URL (starting with http/https) is a real,
    well-formed endpoint and not a fragment or noise.
    """
    if not url or not isinstance(url, str):
        return False

    url = url.strip()

    if len(url) < 10 or len(url) > MAX_PATH_LENGTH:
        return False

    # Check noise indicators
    if NOISE_RE.search(url):
        return False

    try:
        parsed = urlparse(url)
    except Exception:
        return False

    if parsed.scheme not in ("http", "https"):
        return False

    netloc = parsed.netloc
    if not netloc or len(netloc) < 3:
        return False
        
    # Ignore react.dev links often found in frontend bundles
    if "react.dev" in netloc:
        return False

    # Reject netloc that is just punctuation
    cleaned_netloc = re.sub(r"[.:;=/&?#\-]", "", netloc)
    if not cleaned_netloc or len(cleaned_netloc) < 2:
        return False

    # Must have at least one letter in netloc
    if not re.search(r"[a-zA-Z]", netloc):
        return False

    # Reject unresolved template variables in host
    if "{" in netloc or "$" in netloc:
        return False

    # Must have a dot in netloc (real hostname)
    if "." not in netloc:
        return False

    # Reject double-scheme URLs
    if "//http" in url[6:]:
        return False

    # Reject URLs embedded as query parameter values
    path_and_query = parsed.path + "?" + (parsed.query or "")
    if "https://" in path_and_query or "http://" in path_and_query:
        return False

    return True


def is_same_origin(url, base_domain):
    """Check if a URL belongs to the same domain (or subdomain)."""
    try:
        extracted = tldextract.extract(url)
        return extracted.registered_domain.lower() == base_domain.lower()
    except Exception:
        return False


# ---------------------------------------------------------------------------
# Cookie Parsing
# ---------------------------------------------------------------------------
def parse_cookie_string(cookie_str):
    """Parse a raw cookie string like 'key1=val1; key2=val2' into a dict."""
    if not cookie_str:
        return {}
    cookies = {}
    for pair in cookie_str.split(";"):
        pair = pair.strip()
        if "=" in pair:
            key, _, value = pair.partition("=")
            cookies[key.strip()] = value.strip()
    return cookies


# ---------------------------------------------------------------------------
# Misc Helpers
# ---------------------------------------------------------------------------
def truncate(text, max_len=80):
    """Truncate a string and append ellipsis if it exceeds max_len."""
    if len(text) <= max_len:
        return text
    return text[:max_len - 3] + "..."


def sanitize_for_display(text):
    """Remove control characters and excessive whitespace for safe display."""
    text = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", text)
    text = re.sub(r"\s+", " ", text)
    return text.strip()
