"""
Advanced JavaScript/HTML parser for API endpoint extraction.

Implements:
  - Multi-pattern regex extraction for endpoints
  - HTTP method classification from calling context
  - Variable concatenation resolution (de-minification)
  - Modern framework pattern support (Next.js, React, Vue, Angular)
"""

import re
from typing import Optional
from dataclasses import dataclass, field

import jsbeautifier

from api_scanner.utils import is_valid_endpoint, is_valid_full_url, normalize_endpoint


# ---------------------------------------------------------------------------
# Data Model
# ---------------------------------------------------------------------------
@dataclass
class DiscoveredEndpoint:
    """Represents a discovered API endpoint."""

    path: str
    method: str = "GET"
    source: str = ""           # Which JS file / inline script it came from
    raw_match: str = ""        # The raw matched string
    confidence: float = 0.8    # Confidence score (0.0-1.0)
    context_snippet: str = ""  # Surrounding code for schema extraction
    normalized: str = ""       # Normalized path for deduplication
    parameters: dict = field(default_factory=dict)  # Extracted params/schema

    def __post_init__(self):
        if not self.normalized:
            self.normalized = normalize_endpoint(self.path)

    def __hash__(self):
        return hash((self.normalized, self.method))

    def __eq__(self, other):
        if not isinstance(other, DiscoveredEndpoint):
            return False
        return self.normalized == other.normalized and self.method == other.method


# ---------------------------------------------------------------------------
# Regex Patterns for Endpoint Extraction
# ---------------------------------------------------------------------------

# Pattern: Standard API paths in string literals
RE_API_PATH = re.compile(
    r'''["'`](/(?:api|rest|v\d+|graphql|gql|internal|_api|__api|wp-json)'''
    r'''(?:/[a-zA-Z0-9_\-{}\[\].:$]+)*)["'`]''',
    re.IGNORECASE,
)

# Pattern: Full URLs containing API paths
RE_FULL_URL = re.compile(
    r'''["'`](https?://[^\s"'`<>]+/(?:api|rest|v\d+|graphql|gql)'''
    r'''(?:/[a-zA-Z0-9_\-{}\[\].:$]*)*)["'`]''',
    re.IGNORECASE,
)

# Pattern: fetch() calls — capture method + URL
RE_FETCH = re.compile(
    r'''fetch\(\s*["'`]([^"'`]+)["'`]'''
    r'''(?:\s*,\s*\{[^}]*?method\s*:\s*["'`](\w+)["'`])?''',
    re.IGNORECASE | re.DOTALL,
)

# Pattern: axios.<method>() calls
RE_AXIOS = re.compile(
    r'''axios\s*\.\s*(get|post|put|patch|delete|head|options|request)'''
    r'''\s*\(\s*["'`]([^"'`]+)["'`]''',
    re.IGNORECASE,
)

# Pattern: axios() with config object
RE_AXIOS_CONFIG = re.compile(
    r'''axios\s*\(\s*\{[^}]*?url\s*:\s*["'`]([^"'`]+)["'`]'''
    r'''[^}]*?method\s*:\s*["'`](\w+)["'`]''',
    re.IGNORECASE | re.DOTALL,
)

# Pattern: jQuery $.ajax()
RE_JQUERY_AJAX = re.compile(
    r'''\$\s*\.\s*ajax\s*\(\s*\{[^}]*?url\s*:\s*["'`]([^"'`]+)["'`]'''
    r'''(?:[^}]*?(?:type|method)\s*:\s*["'`](\w+)["'`])?''',
    re.IGNORECASE | re.DOTALL,
)

# Pattern: jQuery shorthand $.get(), $.post()
RE_JQUERY_SHORT = re.compile(
    r'''\$\s*\.\s*(get|post|getJSON)\s*\(\s*["'`]([^"'`]+)["'`]''',
    re.IGNORECASE,
)

# Pattern: XMLHttpRequest.open()
RE_XHR = re.compile(
    r'''\.open\s*\(\s*["'`](GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)["'`]'''
    r'''\s*,\s*["'`]([^"'`]+)["'`]''',
    re.IGNORECASE,
)

# Pattern: Generic HTTP client method calls (e.g., http.post(), client.get())
RE_HTTP_CLIENT = re.compile(
    r'''(?:http|client|api|request|service|instance)\s*\.\s*'''
    r'''(get|post|put|patch|delete|head|options)\s*'''
    r'''\(\s*["'`]([^"'`]+)["'`]''',
    re.IGNORECASE,
)

# Pattern: Path-only strings that look like endpoints (e.g., "/users/profile")
RE_PATH_LIKE = re.compile(
    r'''["'`](/[a-zA-Z][a-zA-Z0-9_\-/{}:.\[\]$]*'''
    r'''(?:/[a-zA-Z0-9_\-{}\[\]:.$]+)+)["'`]''',
)

# Pattern: Route definitions (Express, Next.js, etc.)
RE_ROUTE_DEF = re.compile(
    r'''(?:router|app|server)\s*\.\s*(get|post|put|patch|delete|all|use)'''
    r'''\s*\(\s*["'`]([^"'`]+)["'`]''',
    re.IGNORECASE,
)

# Pattern: Template literals with expressions
RE_TEMPLATE_LITERAL = re.compile(
    r'''`([^`]*\$\{[^}]+\}[^`]*)`''',
)

# Pattern: GraphQL operation names and endpoints
RE_GRAPHQL = re.compile(
    r'''(?:query|mutation|subscription)\s+(\w+)''',
    re.IGNORECASE,
)


# ---------------------------------------------------------------------------
# Method Keywords for Contextual Classification
# ---------------------------------------------------------------------------
POST_KEYWORDS = {
    "create", "add", "new", "insert", "submit", "register", "signup",
    "login", "signin", "upload", "import", "send", "post", "save",
    "invite", "subscribe", "checkout", "purchase", "order", "pay",
}
PUT_KEYWORDS = {
    "update", "edit", "modify", "change", "set", "put", "replace",
    "rename", "patch", "toggle", "enable", "disable", "activate",
}
DELETE_KEYWORDS = {
    "delete", "remove", "destroy", "drop", "revoke", "cancel",
    "unsubscribe", "deactivate", "archive", "purge", "clear",
}
PATCH_KEYWORDS = {
    "patch", "partial", "merge",
}


# ---------------------------------------------------------------------------
# Variable Concatenation Resolver
# ---------------------------------------------------------------------------
class VariableResolver:
    """
    Resolves variable-concatenated API paths in minified JavaScript.

    Handles patterns like:
      var a = "/api"; var b = a + "/users";  →  /api/users
      const BASE = "/v1"; fetch(BASE + "/items")  →  /v1/items
      `${baseUrl}/endpoint`  →  resolves if baseUrl is known
    """

    # Match variable declarations with string values
    RE_VAR_DECL = re.compile(
        r'''(?:var|let|const)\s+(\w+)\s*=\s*["'`]([^"'`]+)["'`]''',
    )

    # Match string concatenation: varName + "string" or "string" + varName
    RE_CONCAT = re.compile(
        r'''(\w+)\s*\+\s*["'`]([^"'`]+)["'`]'''
        r'''|["'`]([^"'`]+)["'`]\s*\+\s*(\w+)''',
    )

    # Template literal variable interpolation
    RE_TEMPLATE_VAR = re.compile(
        r'''\$\{(\w+)\}''',
    )

    def __init__(self):
        self.variables: dict[str, str] = {}

    def extract_variables(self, js_content: str) -> None:
        """Build a variable-to-value map from JS declarations."""
        for match in self.RE_VAR_DECL.finditer(js_content):
            var_name = match.group(1)
            var_value = match.group(2)
            # Only track variables that look like URL fragments
            if "/" in var_value or var_value.startswith("http"):
                self.variables[var_name] = var_value

    def resolve_concatenations(self, js_content: str) -> list[str]:
        """
        Find and resolve string concatenation patterns into full paths.
        Returns a list of resolved path strings.
        """
        resolved: list[str] = []

        for match in self.RE_CONCAT.finditer(js_content):
            if match.group(1) and match.group(2):
                # varName + "string"
                var_name = match.group(1)
                suffix = match.group(2)
                if var_name in self.variables:
                    path = self.variables[var_name] + suffix
                    if is_valid_endpoint(path):
                        resolved.append(path)
            elif match.group(3) and match.group(4):
                # "string" + varName
                prefix = match.group(3)
                var_name = match.group(4)
                if var_name in self.variables:
                    path = prefix + self.variables[var_name]
                    if is_valid_endpoint(path):
                        resolved.append(path)

        return resolved

    def resolve_template_literals(self, js_content: str) -> list[str]:
        """Resolve template literal strings with known variable values."""
        resolved: list[str] = []

        for match in RE_TEMPLATE_LITERAL.finditer(js_content):
            template = match.group(1)
            # Replace known variables
            result = template
            has_unresolved = False
            for var_match in self.RE_TEMPLATE_VAR.finditer(template):
                var_name = var_match.group(1)
                if var_name in self.variables:
                    result = result.replace(
                        f"${{{var_name}}}", self.variables[var_name]
                    )
                else:
                    # Replace unknown vars with a placeholder
                    result = result.replace(f"${{{var_name}}}", "{param}")
                    has_unresolved = True

            if "/" in result and is_valid_endpoint(result):
                resolved.append(result)

        return resolved


# ---------------------------------------------------------------------------
# Core Parser
# ---------------------------------------------------------------------------
class EndpointParser:
    """
    Comprehensive endpoint parser that combines multiple extraction strategies.
    """

    def __init__(self, base_url: str = ""):
        self.base_url = base_url
        self.resolver = VariableResolver()
        self._beautifier_opts = jsbeautifier.default_options()
        self._beautifier_opts.indent_size = 2
        self._beautifier_opts.unescape_strings = True

    def parse_all(
        self,
        scripts: dict[str, str],
        inline_scripts: list[str],
        html: str = "",
    ) -> list[DiscoveredEndpoint]:
        """
        Parse all provided content and return discovered endpoints.

        Args:
            scripts: {url: content} map of fetched JS bundles
            inline_scripts: List of inline <script> content strings
            html: Raw HTML of the target page

        Returns:
            Deduplicated list of DiscoveredEndpoint objects
        """
        all_endpoints: list[DiscoveredEndpoint] = []

        # Parse HTML for endpoints
        if html:
            endpoints = self._extract_from_content(html, source="[HTML]")
            all_endpoints.extend(endpoints)

        # Parse inline scripts
        for i, script in enumerate(inline_scripts):
            endpoints = self._extract_from_content(
                script, source=f"[inline-{i}]"
            )
            all_endpoints.extend(endpoints)

        # Parse external JS bundles
        for url, content in scripts.items():
            # De-minify for better analysis
            try:
                beautified = jsbeautifier.beautify(
                    content, self._beautifier_opts
                )
            except Exception:
                beautified = content

            # Extract variables for concatenation resolution
            self.resolver.extract_variables(beautified)

            # Get short filename for source attribution
            source_name = url.split("/")[-1].split("?")[0]
            if len(source_name) > 40:
                source_name = source_name[:37] + "..."

            endpoints = self._extract_from_content(
                beautified, source=source_name
            )
            all_endpoints.extend(endpoints)

            # Resolve concatenated paths
            concat_paths = self.resolver.resolve_concatenations(beautified)
            for path in concat_paths:
                all_endpoints.append(
                    DiscoveredEndpoint(
                        path=path,
                        method="GET",
                        source=source_name,
                        confidence=0.6,
                        raw_match=path,
                    )
                )

            # Resolve template literals
            template_paths = self.resolver.resolve_template_literals(beautified)
            for path in template_paths:
                all_endpoints.append(
                    DiscoveredEndpoint(
                        path=path,
                        method="GET",
                        source=source_name,
                        confidence=0.5,
                        raw_match=path,
                    )
                )

        # Deduplicate
        return self._deduplicate(all_endpoints)

    # ------------------------------------------------------------------
    # Content Extraction
    # ------------------------------------------------------------------
    def _extract_from_content(
        self, content: str, source: str = ""
    ) -> list[DiscoveredEndpoint]:
        """Apply all regex extraction strategies to a content string."""
        endpoints: list[DiscoveredEndpoint] = []

        # --- Pattern 1: Standard API paths ---
        for match in RE_API_PATH.finditer(content):
            path = match.group(1)
            if is_valid_endpoint(path):
                ctx = self._get_context(content, match.start(), 300)
                method = self._classify_method(ctx, path)
                endpoints.append(
                    DiscoveredEndpoint(
                        path=path,
                        method=method,
                        source=source,
                        raw_match=match.group(0),
                        confidence=0.9,
                        context_snippet=ctx,
                    )
                )

        # --- Pattern 2: Full URLs ---
        for match in RE_FULL_URL.finditer(content):
            url = match.group(1)
            # Validate the full URL first
            if not is_valid_full_url(url):
                continue
            # Extract path portion
            from urllib.parse import urlparse

            parsed = urlparse(url)
            path = parsed.path
            if is_valid_endpoint(path):
                ctx = self._get_context(content, match.start(), 300)
                method = self._classify_method(ctx, path)
                endpoints.append(
                    DiscoveredEndpoint(
                        path=path,
                        method=method,
                        source=source,
                        raw_match=url,
                        confidence=0.95,
                        context_snippet=ctx,
                    )
                )

        # --- Pattern 3: fetch() calls ---
        for match in RE_FETCH.finditer(content):
            path = match.group(1)
            method = (match.group(2) or "GET").upper()
            # For full URLs, apply stricter validation
            if path.startswith(("http://", "https://")):
                if not is_valid_full_url(path):
                    continue
            if is_valid_endpoint(path):
                ctx = self._get_context(content, match.start(), 500)
                endpoints.append(
                    DiscoveredEndpoint(
                        path=path,
                        method=method,
                        source=source,
                        raw_match=match.group(0),
                        confidence=0.95,
                        context_snippet=ctx,
                    )
                )

        # --- Pattern 4: axios.<method>() calls ---
        for match in RE_AXIOS.finditer(content):
            method = match.group(1).upper()
            path = match.group(2)
            if method == "REQUEST":
                method = "GET"
            if is_valid_endpoint(path):
                ctx = self._get_context(content, match.start(), 500)
                endpoints.append(
                    DiscoveredEndpoint(
                        path=path,
                        method=method,
                        source=source,
                        raw_match=match.group(0),
                        confidence=0.95,
                        context_snippet=ctx,
                    )
                )

        # --- Pattern 5: axios config object ---
        for match in RE_AXIOS_CONFIG.finditer(content):
            path = match.group(1)
            method = match.group(2).upper()
            if is_valid_endpoint(path):
                ctx = self._get_context(content, match.start(), 500)
                endpoints.append(
                    DiscoveredEndpoint(
                        path=path,
                        method=method,
                        source=source,
                        raw_match=match.group(0),
                        confidence=0.95,
                        context_snippet=ctx,
                    )
                )

        # --- Pattern 6: jQuery $.ajax() ---
        for match in RE_JQUERY_AJAX.finditer(content):
            path = match.group(1)
            method = (match.group(2) or "GET").upper()
            if is_valid_endpoint(path):
                ctx = self._get_context(content, match.start(), 500)
                endpoints.append(
                    DiscoveredEndpoint(
                        path=path,
                        method=method,
                        source=source,
                        raw_match=match.group(0),
                        confidence=0.9,
                        context_snippet=ctx,
                    )
                )

        # --- Pattern 7: jQuery shorthand ---
        for match in RE_JQUERY_SHORT.finditer(content):
            method_name = match.group(1).upper()
            path = match.group(2)
            method = "POST" if method_name == "POST" else "GET"
            if is_valid_endpoint(path):
                ctx = self._get_context(content, match.start(), 300)
                endpoints.append(
                    DiscoveredEndpoint(
                        path=path,
                        method=method,
                        source=source,
                        raw_match=match.group(0),
                        confidence=0.9,
                        context_snippet=ctx,
                    )
                )

        # --- Pattern 8: XMLHttpRequest ---
        for match in RE_XHR.finditer(content):
            method = match.group(1).upper()
            path = match.group(2)
            if is_valid_endpoint(path):
                ctx = self._get_context(content, match.start(), 300)
                endpoints.append(
                    DiscoveredEndpoint(
                        path=path,
                        method=method,
                        source=source,
                        raw_match=match.group(0),
                        confidence=0.95,
                        context_snippet=ctx,
                    )
                )

        # --- Pattern 9: Generic HTTP client ---
        for match in RE_HTTP_CLIENT.finditer(content):
            method = match.group(1).upper()
            path = match.group(2)
            if is_valid_endpoint(path):
                ctx = self._get_context(content, match.start(), 300)
                endpoints.append(
                    DiscoveredEndpoint(
                        path=path,
                        method=method,
                        source=source,
                        raw_match=match.group(0),
                        confidence=0.85,
                        context_snippet=ctx,
                    )
                )

        # --- Pattern 10: Route definitions ---
        for match in RE_ROUTE_DEF.finditer(content):
            method = match.group(1).upper()
            path = match.group(2)
            if method in ("ALL", "USE"):
                method = "GET"
            if is_valid_endpoint(path):
                ctx = self._get_context(content, match.start(), 300)
                endpoints.append(
                    DiscoveredEndpoint(
                        path=path,
                        method=method,
                        source=source,
                        raw_match=match.group(0),
                        confidence=0.85,
                        context_snippet=ctx,
                    )
                )

        # --- Pattern 11: Path-like strings (lower confidence) ---
        for match in RE_PATH_LIKE.finditer(content):
            path = match.group(1)
            if is_valid_endpoint(path) and len(path) > 3:
                # Skip if already captured by higher-confidence patterns
                normalized = normalize_endpoint(path)
                if not any(
                    ep.normalized == normalized for ep in endpoints
                ):
                    ctx = self._get_context(content, match.start(), 200)
                    method = self._classify_method(ctx, path)
                    endpoints.append(
                        DiscoveredEndpoint(
                            path=path,
                            method=method,
                            source=source,
                            raw_match=match.group(0),
                            confidence=0.5,
                            context_snippet=ctx,
                        )
                    )

        return endpoints

    # ------------------------------------------------------------------
    # Method Classification
    # ------------------------------------------------------------------
    def _classify_method(self, context: str, path: str) -> str:
        """
        Classify the HTTP method of an endpoint from its surrounding context
        and the path name itself.
        """
        context_lower = context.lower()
        path_lower = path.lower()
        combined = context_lower + " " + path_lower

        # Check for explicit method keywords in context
        method_patterns = [
            (r'method\s*[:=]\s*["\']?(POST)', "POST"),
            (r'method\s*[:=]\s*["\']?(PUT)', "PUT"),
            (r'method\s*[:=]\s*["\']?(DELETE)', "DELETE"),
            (r'method\s*[:=]\s*["\']?(PATCH)', "PATCH"),
            (r'method\s*[:=]\s*["\']?(OPTIONS)', "OPTIONS"),
        ]
        for pattern, method in method_patterns:
            if re.search(pattern, context, re.IGNORECASE):
                return method

        # Score-based classification from keywords
        scores = {"POST": 0, "PUT": 0, "DELETE": 0, "PATCH": 0, "GET": 0}

        for keyword in POST_KEYWORDS:
            if keyword in combined:
                scores["POST"] += 1
        for keyword in PUT_KEYWORDS:
            if keyword in combined:
                scores["PUT"] += 1
        for keyword in DELETE_KEYWORDS:
            if keyword in combined:
                scores["DELETE"] += 1
        for keyword in PATCH_KEYWORDS:
            if keyword in combined:
                scores["PATCH"] += 1

        # Default bias toward GET
        scores["GET"] += 0.5

        # Return the highest-scoring method
        return max(scores, key=scores.get)

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------
    @staticmethod
    def _get_context(
        content: str, pos: int, window: int = 300
    ) -> str:
        """Get surrounding context for a match position."""
        start = max(0, pos - window)
        end = min(len(content), pos + window)
        return content[start:end]

    @staticmethod
    def _deduplicate(
        endpoints: list[DiscoveredEndpoint],
    ) -> list[DiscoveredEndpoint]:
        """
        Deduplicate endpoints by normalized path + method.
        Keeps the highest-confidence version.
        """
        best: dict[tuple[str, str], DiscoveredEndpoint] = {}
        for ep in endpoints:
            key = (ep.normalized, ep.method)
            if key not in best or ep.confidence > best[key].confidence:
                best[key] = ep
        return sorted(best.values(), key=lambda e: e.path)
