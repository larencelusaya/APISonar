"""
Core scanner orchestrator — coordinates the full scan pipeline.

Pipeline phases:
  1. Crawl  → Fetch target HTML, discover JS/CSS assets
  2. Parse  → Extract endpoints from all fetched assets
  3. Fuzz   → (Optional) Fuzz common API paths
  4. Schema → Extract request body schemas
  5. Probe  → (Optional) Send safe requests, collect status codes
  6. Auth   → (Optional) Authentication reflection mapping
  7. Output → Format and display results, export JSON
"""

import asyncio
import time
import os
from pathlib import Path
from typing import Optional

import aiohttp
from rich.console import Console

from api_scanner.utils import (
    DEFAULT_HEADERS,
    parse_target,
    resolve_url,
    is_valid_endpoint,
    normalize_endpoint,
)
from api_scanner.crawler import AssetCrawler
from api_scanner.parser import EndpointParser, DiscoveredEndpoint
from api_scanner.schema import SchemaExtractor
from api_scanner.prober import LivenessProber, AuthReflectionMapper
from api_scanner.output import OutputFormatter


# ---------------------------------------------------------------------------
# Wordlist Loader
# ---------------------------------------------------------------------------
def _load_wordlist() -> list[str]:
    """Load the built-in API paths wordlist."""
    wordlist_path = (
        Path(__file__).parent.parent / "wordlists" / "common_api_paths.txt"
    )
    if not wordlist_path.exists():
        return []
    with open(wordlist_path, "r", encoding="utf-8") as f:
        return [
            line.strip()
            for line in f
            if line.strip() and not line.startswith("#")
        ]


# ---------------------------------------------------------------------------
# Scanner
# ---------------------------------------------------------------------------
class Scanner:
    """
    Core scan orchestrator that coordinates all scanner components.
    """

    def __init__(
        self,
        target: str,
        cookie: Optional[str] = None,
        output: Optional[str] = None,
        delay: float = 0,
        probe: bool = False,
        fuzz: bool = False,
        threads: int = 50,
        timeout: int = 15,
        user_agent: Optional[str] = None,
    ):
        self.target_raw = target
        self.cookie = cookie
        self.output_path = output
        self.delay = delay
        self.probe_enabled = probe
        self.fuzz_enabled = fuzz
        self.threads = threads
        self.timeout = timeout
        self.user_agent = user_agent

        # Parse target
        self.target = parse_target(target)

        # Output
        self.console = Console()
        self.formatter = OutputFormatter(self.console)

        # Results
        self.endpoints: list[DiscoveredEndpoint] = []
        self.probe_results: Optional[dict] = None
        self.auth_results: Optional[dict] = None

    async def run(self, interactive: bool = False) -> None:
        """Execute the full scan pipeline."""
        start_time = time.monotonic()

        # Only display banner and config if NOT in interactive mode
        # (interactive mode handles the banner itself)
        if not interactive:
            self.formatter.print_banner()

        # Build session headers
        headers = dict(DEFAULT_HEADERS)
        if self.user_agent:
            headers["User-Agent"] = self.user_agent
        if self.cookie:
            headers["Cookie"] = self.cookie

        # Create aiohttp session
        connector = aiohttp.TCPConnector(
            limit=self.threads,
            ssl=False,  # Don't verify SSL (with warning)
            enable_cleanup_closed=True,
        )
        client_timeout = aiohttp.ClientTimeout(
            total=self.timeout,
            connect=10,
        )

        self.console.print()
        self.formatter.print_warning(
            "SSL verification disabled for maximum compatibility"
        )

        async with aiohttp.ClientSession(
            connector=connector,
            headers=headers,
            timeout=client_timeout,
        ) as session:
            assets_count = 0

            # ═══════════════════════════════════════════════════════
            # Phase 1: Crawl
            # ═══════════════════════════════════════════════════════
            self.formatter.print_phase(1, "Asset Discovery & Crawling")

            crawler = AssetCrawler(
                session=session,
                base_url=self.target["base_url"],
                domain=self.target["domain"],
                delay=self.delay,
                max_concurrent=self.threads,
                console=self.console,
            )

            with self.formatter.create_progress() as progress:
                task = progress.add_task("Crawling target...", total=None)
                crawl_data = await crawler.crawl()
                progress.update(task, completed=True)

            # Report crawl results
            scripts_count = len(crawl_data["scripts"])
            inline_count = len(crawl_data["inline_scripts"])
            sourcemap_count = len(crawl_data["source_maps"])
            assets_count = scripts_count + inline_count

            self.formatter.print_success(
                f"Fetched target page "
                f"({len(crawl_data['html']):,} bytes)"
            )
            self.formatter.print_success(
                f"Discovered {scripts_count} external JS bundles, "
                f"{inline_count} inline scripts"
            )
            if sourcemap_count:
                self.formatter.print_success(
                    f"Found {sourcemap_count} exposed source maps!"
                )

            # ═══════════════════════════════════════════════════════
            # Phase 2: Parse & Extract Endpoints
            # ═══════════════════════════════════════════════════════
            self.formatter.print_phase(2, "Endpoint Extraction & Analysis")

            parser = EndpointParser(base_url=self.target["base_url"])

            with self.formatter.create_progress() as progress:
                task = progress.add_task(
                    "Parsing assets...", total=None
                )

                self.endpoints = parser.parse_all(
                    scripts=crawl_data["scripts"],
                    inline_scripts=crawl_data["inline_scripts"],
                    html=crawl_data["html"],
                )
                progress.update(task, completed=True)

            # Also parse source maps if available
            if crawl_data["source_maps"]:
                sourcemap_endpoints = parser.parse_all(
                    scripts=crawl_data["source_maps"],
                    inline_scripts=[],
                )
                # Merge with main endpoints (dedup)
                existing = {(ep.normalized, ep.method) for ep in self.endpoints}
                for ep in sourcemap_endpoints:
                    if (ep.normalized, ep.method) not in existing:
                        self.endpoints.append(ep)
                        existing.add((ep.normalized, ep.method))

            self.formatter.print_success(
                f"Extracted {len(self.endpoints)} unique endpoints from "
                f"client-side code"
            )

            # ═══════════════════════════════════════════════════════
            # Phase 3: Directory Fuzzing (Optional)
            # ═══════════════════════════════════════════════════════
            if self.fuzz_enabled:
                self.formatter.print_phase(3, "Directory Fuzzing")

                wordlist = _load_wordlist()
                if wordlist:
                    fuzz_found = 0

                    with self.formatter.create_progress() as progress:
                        task = progress.add_task(
                            "Fuzzing API paths...", total=len(wordlist)
                        )

                        fuzz_semaphore = asyncio.Semaphore(
                            min(self.threads, 20)
                        )

                        async def _fuzz_path(path: str):
                            nonlocal fuzz_found
                            async with fuzz_semaphore:
                                if self.delay > 0:
                                    await asyncio.sleep(self.delay)
                                url = resolve_url(
                                    self.target["base_url"], path
                                )
                                try:
                                    async with session.head(
                                        url,
                                        allow_redirects=True,
                                        timeout=aiohttp.ClientTimeout(
                                            total=8
                                        ),
                                    ) as resp:
                                        if resp.status not in (404, 405, 502, 503):
                                            # Found a live endpoint
                                            existing_paths = {
                                                ep.normalized
                                                for ep in self.endpoints
                                            }
                                            norm = normalize_endpoint(path)
                                            if norm not in existing_paths:
                                                self.endpoints.append(
                                                    DiscoveredEndpoint(
                                                        path=path,
                                                        method="GET",
                                                        source="[fuzz]",
                                                        confidence=0.7,
                                                    )
                                                )
                                                fuzz_found += 1
                                except Exception:
                                    pass
                                finally:
                                    progress.advance(task)

                        tasks = [
                            asyncio.create_task(_fuzz_path(p))
                            for p in wordlist
                        ]
                        await asyncio.gather(*tasks, return_exceptions=True)

                    self.formatter.print_success(
                        f"Fuzzing discovered {fuzz_found} additional endpoints "
                        f"(from {len(wordlist)} paths tested)"
                    )
                else:
                    self.formatter.print_warning(
                        "Wordlist not found — skipping fuzzing"
                    )

            # ═══════════════════════════════════════════════════════
            # Phase 4: Schema Extraction
            # ═══════════════════════════════════════════════════════
            self.formatter.print_phase(
                4 if not self.fuzz_enabled else 4,
                "Schema Blueprint Extraction",
            )

            schema_extractor = SchemaExtractor()
            schema_count = 0

            with self.formatter.create_progress() as progress:
                task = progress.add_task(
                    "Extracting schemas...", total=len(self.endpoints)
                )

                for ep in self.endpoints:
                    if ep.method in ("POST", "PUT", "PATCH") and ep.context_snippet:
                        schema = schema_extractor.extract_schema(
                            ep.context_snippet
                        )
                        if schema:
                            ep.parameters = schema
                            schema_count += 1
                    progress.advance(task)

            self.formatter.print_success(
                f"Extracted {schema_count} request body schemas"
            )

            # ═══════════════════════════════════════════════════════
            # Phase 5: Liveness Probing (Optional)
            # ═══════════════════════════════════════════════════════
            if self.probe_enabled and self.endpoints:
                self.formatter.print_phase(5, "Liveness Probing")

                prober = LivenessProber(
                    session=session,
                    base_url=self.target["base_url"],
                    delay=self.delay,
                    max_concurrent=min(self.threads, 15),
                    timeout=self.timeout,
                    console=self.console,
                )

                with self.formatter.create_progress() as progress:
                    task = progress.add_task(
                        "Probing endpoints...",
                        total=len(self.endpoints),
                    )

                    async def _probe_progress(ep, result):
                        progress.advance(task)

                    self.probe_results = await prober.probe_many(
                        self.endpoints,
                        progress_callback=_probe_progress,
                    )

                # Count results
                live_count = sum(
                    1
                    for p in self.probe_results.values()
                    if not p.error and 200 <= p.status_code < 400
                )
                self.formatter.print_success(
                    f"Probed {len(self.probe_results)} endpoints — "
                    f"{live_count} responding (2xx/3xx)"
                )

                # ═══════════════════════════════════════════════════
                # Phase 6: Auth Reflection (if cookie provided)
                # ═══════════════════════════════════════════════════
                if self.cookie and self.endpoints:
                    self.formatter.print_phase(6, "Authentication Reflection")
                    self.formatter.print_info(
                        "Comparing authed vs. unauthed responses..."
                    )

                    auth_mapper = AuthReflectionMapper(
                        base_url=self.target["base_url"],
                        cookie_header=self.cookie,
                        delay=self.delay,
                        max_concurrent=min(self.threads, 5),
                        timeout=self.timeout,
                        console=self.console,
                    )

                    with self.formatter.create_progress() as progress:
                        task = progress.add_task(
                            "Analyzing auth...",
                            total=len(self.endpoints),
                        )

                        async def _auth_progress(ep, result):
                            progress.advance(task)

                        self.auth_results = await auth_mapper.analyze_many(
                            self.endpoints,
                            authed_session=session,
                            progress_callback=_auth_progress,
                        )

                    # Count classifications
                    auth_req = sum(
                        1
                        for a in self.auth_results.values()
                        if a.classification == "AUTH_REQUIRED"
                    )
                    public = sum(
                        1
                        for a in self.auth_results.values()
                        if a.classification == "PUBLIC"
                    )
                    self.formatter.print_success(
                        f"Auth analysis complete — "
                        f"{auth_req} require auth, {public} public"
                    )

        # ═══════════════════════════════════════════════════════════
        # Phase 7: Output
        # ═══════════════════════════════════════════════════════════
        scan_duration = time.monotonic() - start_time

        self.formatter.print_phase(7, "Results")

        # Sort endpoints: by path, then by method
        self.endpoints.sort(key=lambda e: (e.path, e.method))

        # Print results table
        self.formatter.print_results(
            self.endpoints,
            probe_results=self.probe_results,
            auth_results=self.auth_results,
        )

        # Print summary
        self.formatter.print_summary(
            self.endpoints,
            probe_results=self.probe_results,
            auth_results=self.auth_results,
            scan_duration=scan_duration,
            assets_fetched=assets_count,
        )

        # Export JSON if requested
        if self.output_path:
            self.formatter.export_json(
                filepath=self.output_path,
                target=self.target_raw,
                endpoints=self.endpoints,
                scan_duration=scan_duration,
                probe_results=self.probe_results,
                auth_results=self.auth_results,
                probe_enabled=self.probe_enabled,
                cookie_provided=bool(self.cookie),
            )
