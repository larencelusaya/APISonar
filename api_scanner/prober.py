"""
Liveness prober and authentication reflection mapper.

Sends safe baseline requests to discovered endpoints to:
  - Verify they respond (liveness)
  - Record HTTP status codes and content lengths
  - Compare authenticated vs. unauthenticated responses
    to detect broken authentication patterns
"""

import asyncio
import time
from typing import Optional
from dataclasses import dataclass, field

import aiohttp

from api_scanner.utils import resolve_url


# ---------------------------------------------------------------------------
# Data Models
# ---------------------------------------------------------------------------
@dataclass
class ProbeResult:
    """Result of probing a single endpoint."""

    status_code: int = 0
    content_length: int = 0
    response_time_ms: float = 0.0
    error: Optional[str] = None
    headers: dict = field(default_factory=dict)


@dataclass
class AuthReflectionResult:
    """Result of authentication reflection analysis."""

    classification: str = "UNKNOWN"  # PUBLIC, AUTH_REQUIRED, FORBIDDEN, PARTIAL_AUTH
    with_cookie_status: int = 0
    without_cookie_status: int = 0
    with_cookie_length: int = 0
    without_cookie_length: int = 0
    detail: str = ""


# ---------------------------------------------------------------------------
# Liveness Prober
# ---------------------------------------------------------------------------
class LivenessProber:
    """
    Sends safe baseline requests to discovered endpoints to verify
    they respond and to record their status codes.
    """

    # Safe methods that don't modify state
    SAFE_METHODS_FOR_PROBE = {"GET", "HEAD", "OPTIONS"}

    # For non-safe methods, we probe with OPTIONS or HEAD instead
    METHOD_DOWNGRADE = {
        "POST": "OPTIONS",
        "PUT": "OPTIONS",
        "PATCH": "OPTIONS",
        "DELETE": "OPTIONS",
    }

    def __init__(
        self,
        session: aiohttp.ClientSession,
        base_url: str,
        delay: float = 0,
        max_concurrent: int = 10,
        timeout: int = 15,
        console=None,
    ):
        self.session = session
        self.base_url = base_url
        self.delay = delay
        self.semaphore = asyncio.Semaphore(max_concurrent)
        self.timeout = aiohttp.ClientTimeout(total=timeout)
        self.console = console

    async def probe_endpoint(
        self,
        path: str,
        method: str = "GET",
    ) -> ProbeResult:
        """
        Send a safe request to a single endpoint.

        For non-safe methods (POST, PUT, DELETE, PATCH), the probe
        downgrades to OPTIONS to avoid side effects.
        """
        # Determine the actual method to use for probing
        probe_method = method
        if method not in self.SAFE_METHODS_FOR_PROBE:
            probe_method = self.METHOD_DOWNGRADE.get(method, "OPTIONS")

        url = resolve_url(self.base_url, path)

        async with self.semaphore:
            if self.delay > 0:
                await asyncio.sleep(self.delay)

            start = time.monotonic()
            try:
                async with self.session.request(
                    probe_method,
                    url,
                    timeout=self.timeout,
                    allow_redirects=True,
                    max_redirects=5,
                ) as resp:
                    elapsed = (time.monotonic() - start) * 1000

                    # Read content-length from headers or body
                    content_length = resp.content_length or 0
                    if content_length == 0:
                        try:
                            body = await resp.read()
                            content_length = len(body)
                        except Exception:
                            pass

                    # Capture relevant response headers
                    interesting_headers = {}
                    for h in (
                        "Server",
                        "X-Powered-By",
                        "Content-Type",
                        "WWW-Authenticate",
                        "Allow",
                        "Access-Control-Allow-Methods",
                        "X-Request-Id",
                    ):
                        if h in resp.headers:
                            interesting_headers[h] = resp.headers[h]

                    return ProbeResult(
                        status_code=resp.status,
                        content_length=content_length,
                        response_time_ms=round(elapsed, 1),
                        headers=interesting_headers,
                    )

            except asyncio.TimeoutError:
                elapsed = (time.monotonic() - start) * 1000
                return ProbeResult(
                    error="TIMEOUT",
                    response_time_ms=round(elapsed, 1),
                )
            except aiohttp.ClientSSLError:
                elapsed = (time.monotonic() - start) * 1000
                return ProbeResult(
                    error="SSL_ERR",
                    response_time_ms=round(elapsed, 1),
                )
            except aiohttp.ClientConnectorError:
                elapsed = (time.monotonic() - start) * 1000
                return ProbeResult(
                    error="CONN_ERR",
                    response_time_ms=round(elapsed, 1),
                )
            except aiohttp.ServerDisconnectedError:
                elapsed = (time.monotonic() - start) * 1000
                return ProbeResult(
                    error="DISCONNECT",
                    response_time_ms=round(elapsed, 1),
                )
            except Exception as exc:
                elapsed = (time.monotonic() - start) * 1000
                return ProbeResult(
                    error=f"ERR: {type(exc).__name__}",
                    response_time_ms=round(elapsed, 1),
                )

    async def probe_many(
        self,
        endpoints: list,
        progress_callback=None,
    ) -> dict:
        """
        Probe multiple endpoints concurrently.

        Args:
            endpoints: List of DiscoveredEndpoint objects
            progress_callback: Optional async callback(endpoint, result) for progress

        Returns:
            Dict mapping (normalized_path, method) → ProbeResult
        """
        results = {}

        async def _probe_one(ep):
            result = await self.probe_endpoint(ep.path, ep.method)
            results[(ep.normalized, ep.method)] = result
            if progress_callback:
                await progress_callback(ep, result)

        tasks = [asyncio.create_task(_probe_one(ep)) for ep in endpoints]
        await asyncio.gather(*tasks, return_exceptions=True)

        return results


# ---------------------------------------------------------------------------
# Authentication Reflection Mapper
# ---------------------------------------------------------------------------
class AuthReflectionMapper:
    """
    Compares authenticated vs. unauthenticated responses to detect
    broken authentication patterns.

    For each endpoint, sends two requests:
      1. With the user-supplied cookie/session
      2. Without any authentication

    Then classifies the endpoint based on the response differences.
    """

    def __init__(
        self,
        base_url: str,
        cookie_header: str,
        delay: float = 0,
        max_concurrent: int = 5,
        timeout: int = 15,
        console=None,
    ):
        self.base_url = base_url
        self.cookie_header = cookie_header
        self.delay = delay
        self.semaphore = asyncio.Semaphore(max_concurrent)
        self.timeout = aiohttp.ClientTimeout(total=timeout)
        self.console = console

        # Create a separate session without cookies for comparison
        self._connector_kwargs = {
            "ssl": False,
            "limit": max_concurrent,
        }

    async def analyze_endpoint(
        self,
        path: str,
        method: str,
        authed_session: aiohttp.ClientSession,
    ) -> AuthReflectionResult:
        """
        Analyze a single endpoint for authentication requirements
        by comparing authed vs. unauthed responses.
        """
        url = resolve_url(self.base_url, path)

        # Determine safe probe method
        probe_method = method
        if method in ("POST", "PUT", "PATCH", "DELETE"):
            probe_method = "OPTIONS"

        async with self.semaphore:
            # Request 1: With authentication (use existing session)
            authed_result = await self._safe_request(
                authed_session, probe_method, url
            )

            if self.delay > 0:
                await asyncio.sleep(self.delay)

            # Request 2: Without authentication (fresh session, no cookies)
            connector = aiohttp.TCPConnector(**self._connector_kwargs)
            async with aiohttp.ClientSession(connector=connector) as clean_session:
                unauthed_result = await self._safe_request(
                    clean_session, probe_method, url
                )

        return self._classify(authed_result, unauthed_result)

    async def analyze_many(
        self,
        endpoints: list,
        authed_session: aiohttp.ClientSession,
        progress_callback=None,
    ) -> dict:
        """
        Analyze multiple endpoints for auth requirements.

        Returns dict mapping (normalized_path, method) → AuthReflectionResult
        """
        results = {}

        async def _analyze_one(ep):
            result = await self.analyze_endpoint(
                ep.path, ep.method, authed_session
            )
            results[(ep.normalized, ep.method)] = result
            if progress_callback:
                await progress_callback(ep, result)

        tasks = [asyncio.create_task(_analyze_one(ep)) for ep in endpoints]
        await asyncio.gather(*tasks, return_exceptions=True)

        return results

    # ------------------------------------------------------------------
    # Internal
    # ------------------------------------------------------------------
    async def _safe_request(
        self,
        session: aiohttp.ClientSession,
        method: str,
        url: str,
    ) -> ProbeResult:
        """Perform a safe HTTP request, handling all errors."""
        try:
            async with session.request(
                method,
                url,
                timeout=self.timeout,
                allow_redirects=True,
            ) as resp:
                content_length = resp.content_length or 0
                if content_length == 0:
                    try:
                        body = await resp.read()
                        content_length = len(body)
                    except Exception:
                        pass

                return ProbeResult(
                    status_code=resp.status,
                    content_length=content_length,
                )
        except Exception as exc:
            return ProbeResult(error=type(exc).__name__)

    @staticmethod
    def _classify(
        authed: ProbeResult, unauthed: ProbeResult
    ) -> AuthReflectionResult:
        """Classify authentication requirement based on response comparison."""
        result = AuthReflectionResult(
            with_cookie_status=authed.status_code,
            without_cookie_status=unauthed.status_code,
            with_cookie_length=authed.content_length,
            without_cookie_length=unauthed.content_length,
        )

        # Both errored
        if authed.error and unauthed.error:
            result.classification = "ERROR"
            result.detail = f"Both requests failed: {authed.error}"
            return result

        a_status = authed.status_code
        u_status = unauthed.status_code

        # Case 1: Both return the same status
        if a_status == u_status:
            # Check if content length differs significantly
            if authed.content_length and unauthed.content_length:
                length_diff = abs(
                    authed.content_length - unauthed.content_length
                )
                if length_diff > 50:
                    result.classification = "PARTIAL_AUTH"
                    result.detail = (
                        f"Same status ({a_status}) but body differs "
                        f"by {length_diff} bytes — data filtering likely"
                    )
                    return result

            if a_status in (403, 401):
                result.classification = "FORBIDDEN"
                result.detail = (
                    f"Blocked regardless of auth ({a_status})"
                )
            else:
                result.classification = "PUBLIC"
                result.detail = (
                    f"Same response with/without auth ({a_status})"
                )
            return result

        # Case 2: Authed succeeds, unauthed gets 401/403
        if 200 <= a_status < 400 and u_status in (401, 403):
            result.classification = "AUTH_REQUIRED"
            result.detail = (
                f"Auth: {a_status}, No-Auth: {u_status} — "
                f"properly secured endpoint"
            )
            return result

        # Case 3: Authed gets 401/403 too
        if a_status in (401, 403):
            result.classification = "FORBIDDEN"
            result.detail = (
                f"Cookie insufficient — Auth: {a_status}, "
                f"No-Auth: {u_status}"
            )
            return result

        # Case 4: Different statuses but both non-auth related
        if 200 <= a_status < 400 and 200 <= u_status < 400:
            result.classification = "PUBLIC"
            result.detail = (
                f"Different redirect behavior — Auth: {a_status}, "
                f"No-Auth: {u_status}"
            )
            return result

        # Default: Something unexpected
        result.classification = "UNKNOWN"
        result.detail = f"Auth: {a_status}, No-Auth: {u_status}"
        return result
