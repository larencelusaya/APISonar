"""
Async asset crawler — discovers and fetches HTML pages, JavaScript bundles,
and other client-side assets from the target for analysis.
"""

import re
import asyncio
from urllib.parse import urljoin, urlparse
from typing import Optional

import aiohttp
from bs4 import BeautifulSoup

from api_scanner.utils import (
    DEFAULT_HEADERS,
    JS_EXTENSIONS,
    is_same_origin,
    resolve_url,
)


# ---------------------------------------------------------------------------
# Regex patterns for discovering additional asset references in JS
# ---------------------------------------------------------------------------
# Webpack chunk manifest: __webpack_require__.p + "static/js/chunk-xxx.js"
RE_WEBPACK_CHUNK = re.compile(
    r'__webpack_require__\.\w\s*\+\s*["\']([^"\']+\.js(?:\?[^"\']*)?)["\']',
    re.IGNORECASE,
)
# Generic JS file references inside strings
RE_JS_FILE_REF = re.compile(
    r'["\']([^"\']*?\.(?:js|mjs|cjs|jsx)(?:\?[^"\']*)?)["\']',
    re.IGNORECASE,
)
# Source map references
RE_SOURCEMAP = re.compile(
    r'//[#@]\s*sourceMappingURL\s*=\s*(\S+)',
)
# Next.js build manifest / _buildManifest.js references
RE_NEXTJS_MANIFEST = re.compile(
    r'["\']([^"\']*_(?:build|ssg)Manifest\.js(?:\?[^"\']*)?)["\']',
    re.IGNORECASE,
)


class AssetCrawler:
    """
    Discovers and fetches client-side assets (HTML, JS bundles) from a target.
    """

    def __init__(
        self,
        session: aiohttp.ClientSession,
        base_url: str,
        domain: str,
        delay: float = 0,
        max_concurrent: int = 20,
        console=None,
    ):
        self.session = session
        self.base_url = base_url
        self.domain = domain
        self.delay = delay
        self.semaphore = asyncio.Semaphore(max_concurrent)
        self.console = console
        # Track fetched URLs to avoid duplicates
        self._fetched_urls: set[str] = set()

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------
    async def crawl(self) -> dict:
        """
        Crawl the target and return all discovered content.

        Returns a dict:
          {
            "html":    str,           # Raw HTML of the target page
            "scripts": {url: content} # Fetched JS bundle contents
            "inline_scripts": [str]   # Inline <script> contents
            "source_maps": {url: content}  # Fetched source maps (if exposed)
          }
        """
        result = {
            "html": "",
            "scripts": {},
            "inline_scripts": [],
            "source_maps": {},
        }

        # Phase 1: Fetch the target page
        html = await self._fetch_text(self.base_url)
        if not html:
            return result
        result["html"] = html

        # Phase 2: Discover assets from HTML
        script_urls, inline_scripts = self._discover_assets_from_html(html)
        result["inline_scripts"] = inline_scripts

        # Phase 3: Fetch all external scripts concurrently
        script_contents = await self._fetch_many(script_urls)
        result["scripts"].update(script_contents)

        # Phase 4: Discover additional chunks from fetched JS
        additional_urls: set[str] = set()
        for _url, content in script_contents.items():
            additional_urls.update(self._discover_chunks_from_js(content))

        # Remove already-fetched URLs
        additional_urls -= self._fetched_urls
        if additional_urls:
            extra_contents = await self._fetch_many(additional_urls)
            result["scripts"].update(extra_contents)

        # Phase 5: Check for exposed source maps
        source_map_urls: set[str] = set()
        for _url, content in result["scripts"].items():
            for match in RE_SOURCEMAP.finditer(content):
                map_url = match.group(1)
                if not map_url.startswith("data:"):
                    source_map_urls.add(resolve_url(_url, map_url))

        if source_map_urls:
            result["source_maps"] = await self._fetch_many(source_map_urls)

        return result

    # ------------------------------------------------------------------
    # HTML Parsing
    # ------------------------------------------------------------------
    def _discover_assets_from_html(
        self, html: str
    ) -> tuple[set[str], list[str]]:
        """
        Parse HTML to discover external script URLs and inline script content.
        Returns (set_of_urls, list_of_inline_script_contents).
        """
        soup = BeautifulSoup(html, "html.parser")
        external_urls: set[str] = set()
        inline_scripts: list[str] = []

        # <script> tags
        for tag in soup.find_all("script"):
            src = tag.get("src")
            if src:
                full_url = resolve_url(self.base_url, src)
                if self._is_relevant_url(full_url):
                    external_urls.add(full_url)
            elif tag.string and len(tag.string.strip()) > 20:
                inline_scripts.append(tag.string)

        # <link rel="preload" as="script"> or <link rel="modulepreload">
        for tag in soup.find_all("link"):
            rel = tag.get("rel", [])
            if isinstance(rel, list):
                rel = " ".join(rel)
            href = tag.get("href", "")
            if href and (
                ("preload" in rel and tag.get("as") == "script")
                or "modulepreload" in rel
            ):
                full_url = resolve_url(self.base_url, href)
                if self._is_relevant_url(full_url):
                    external_urls.add(full_url)

        # data-* attributes that look like JS URLs
        for tag in soup.find_all(attrs={"data-src": True}):
            src = tag["data-src"]
            if any(src.endswith(ext) for ext in JS_EXTENSIONS):
                external_urls.add(resolve_url(self.base_url, src))

        # Next.js specific: __NEXT_DATA__ script, _next/ references
        for tag in soup.find_all("script", id="__NEXT_DATA__"):
            if tag.string:
                inline_scripts.append(tag.string)

        # Search HTML for additional JS references (e.g., dynamically injected)
        for match in RE_JS_FILE_REF.finditer(html):
            url = match.group(1)
            if not url.startswith(("data:", "blob:")) and len(url) < 300:
                full_url = resolve_url(self.base_url, url)
                if self._is_relevant_url(full_url):
                    external_urls.add(full_url)

        return external_urls, inline_scripts

    # ------------------------------------------------------------------
    # JS Chunk Discovery
    # ------------------------------------------------------------------
    def _discover_chunks_from_js(self, js_content: str) -> set[str]:
        """Extract additional chunk/bundle URLs from JS content."""
        urls: set[str] = set()

        for pattern in (RE_WEBPACK_CHUNK, RE_NEXTJS_MANIFEST):
            for match in pattern.finditer(js_content):
                path = match.group(1)
                full_url = resolve_url(self.base_url, path)
                if self._is_relevant_url(full_url):
                    urls.add(full_url)

        return urls

    # ------------------------------------------------------------------
    # HTTP Fetching
    # ------------------------------------------------------------------
    async def _fetch_text(self, url: str) -> Optional[str]:
        """Fetch a single URL and return its text content."""
        if url in self._fetched_urls:
            return None
        self._fetched_urls.add(url)

        async with self.semaphore:
            if self.delay > 0:
                await asyncio.sleep(self.delay)
            try:
                async with self.session.get(
                    url,
                    allow_redirects=True,
                    max_redirects=5,
                ) as resp:
                    if resp.status != 200:
                        return None
                    content_type = resp.headers.get("Content-Type", "")
                    # Reject obviously binary content
                    if any(
                        t in content_type
                        for t in ("image/", "audio/", "video/", "font/")
                    ):
                        return None
                    text = await resp.text(errors="replace")
                    return text
            except asyncio.TimeoutError:
                if self.console:
                    self.console.print(
                        f"  [dim]Timeout fetching: {url}[/dim]"
                    )
                return None
            except aiohttp.ClientError as exc:
                if self.console:
                    self.console.print(
                        f"  [dim]Error fetching {url}: {exc}[/dim]"
                    )
                return None
            except Exception as exc:
                if self.console:
                    self.console.print(
                        f"  [dim]Unexpected error fetching {url}: {exc}[/dim]"
                    )
                return None

    async def _fetch_many(self, urls: set[str]) -> dict[str, str]:
        """Fetch multiple URLs concurrently, returning {url: content}."""
        tasks = {url: asyncio.create_task(self._fetch_text(url)) for url in urls}
        results = {}
        for url, task in tasks.items():
            content = await task
            if content:
                results[url] = content
        return results

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------
    def _is_relevant_url(self, url: str) -> bool:
        """Check if a URL is worth fetching (same origin, JS file, etc.)."""
        if not url or url in self._fetched_urls:
            return False
        parsed = urlparse(url)
        path_lower = parsed.path.lower()
        # Must be a JS file
        if not any(path_lower.endswith(ext) for ext in JS_EXTENSIONS):
            # Also allow paths without extensions (could be JS bundles)
            if "." in path_lower.split("/")[-1]:
                return False
        # Prefer same origin, but allow CDN-hosted bundles
        return True
