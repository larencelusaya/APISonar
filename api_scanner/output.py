"""
Rich CLI output formatter and JSON exporter.

Handles:
  - ASCII banner display
  - Color-coded results table
  - Progress bars for scan phases
  - JSON file export
  - Summary statistics panel
"""

import json
import datetime
from typing import Optional
from pathlib import Path

from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.text import Text
from rich.align import Align
from rich.columns import Columns
from rich.progress import (
    Progress,
    SpinnerColumn,
    TextColumn,
    BarColumn,
    TaskProgressColumn,
    TimeElapsedColumn,
    MofNCompleteColumn,
)
from rich import box

from api_scanner import __version__


# ---------------------------------------------------------------------------
# ASCII Banner
# ---------------------------------------------------------------------------
BANNER = r"""
[bold cyan]
    ___    ____  _________                       
   /   |  / __ \/  _/ ___/____  ____  ____ ______
  / /| | / /_/ // / \__ \/ __ \/ __ \/ __ `/ ___/
 / ___ |/ ____// / ___/ / /_/ / / / / /_/ / /    
/_/  |_/_/   /___//____/\____/_/ /_/\__,_/_/     
[/bold cyan]"""

SUBTITLE = (
    f"[dim]v{__version__} | APISonar | June 12, 2026 | Created by John Larence Lusaya | larencelusaya.com[/dim]"
)

DISCLAIMER = (
    "[bold yellow]Legal Disclaimer:[/bold yellow] This tool is for educational and authorized security testing only. It performs passive/semi-passive\n"
    "reconnaissance without executing destructive payloads. The original author and contributors assume no liability for any\n"
    "misuse, damage, or actions taken by third parties to exploit targeted systems."
)


# ---------------------------------------------------------------------------
# Status Color Mapping
# ---------------------------------------------------------------------------
def _status_style(status: int) -> str:
    """Return a Rich style string based on HTTP status code."""
    if status == 0:
        return "dim"
    if 200 <= status < 300:
        return "bold green"
    if status in (301, 302, 307, 308):
        return "bold yellow"
    if status in (401, 403):
        return "bold yellow"
    if status == 404:
        return "dim"
    if status == 429:
        return "bold magenta"
    if status >= 500:
        return "bold red"
    return "white"


def _auth_style(classification: str) -> str:
    """Return a Rich style string based on auth classification."""
    styles = {
        "PUBLIC": "green",
        "AUTH_REQUIRED": "yellow",
        "FORBIDDEN": "red",
        "PARTIAL_AUTH": "magenta",
        "UNKNOWN": "dim",
        "ERROR": "dim red",
    }
    return styles.get(classification, "white")


def _method_style(method: str) -> str:
    """Return a Rich style string based on HTTP method."""
    styles = {
        "GET": "bold cyan",
        "POST": "bold green",
        "PUT": "bold yellow",
        "PATCH": "bold magenta",
        "DELETE": "bold red",
        "OPTIONS": "dim",
        "HEAD": "dim",
    }
    return styles.get(method, "white")


# ---------------------------------------------------------------------------
# Output Formatter
# ---------------------------------------------------------------------------
class OutputFormatter:
    """Handles all CLI display and JSON export functionality."""

    def __init__(self, console: Optional[Console] = None):
        self.console = console or Console()

    # ------------------------------------------------------------------
    # Banner & Info
    # ------------------------------------------------------------------
    def print_banner(self) -> None:
        """Display the ASCII art banner."""
        self.console.print(Align.left(Text.from_markup(BANNER)))
        self.console.print(SUBTITLE, justify="left", highlight=False)
        self.console.print()
        self.console.print(DISCLAIMER, justify="left", highlight=False)
        self.console.print()


    # ------------------------------------------------------------------
    # Progress Bars
    # ------------------------------------------------------------------
    def create_progress(self, description: str = "") -> Progress:
        """Create a rich Progress bar instance."""
        return Progress(
            SpinnerColumn("dots", style="cyan"),
            TextColumn("[bold cyan]{task.description}"),
            BarColumn(bar_width=40, style="cyan", complete_style="bold green"),
            MofNCompleteColumn(),
            TextColumn("•"),
            TimeElapsedColumn(),
            console=self.console,
            transient=True,
        )

    # ------------------------------------------------------------------
    # Results Table
    # ------------------------------------------------------------------
    def print_results(
        self,
        endpoints: list,
        probe_results: Optional[dict] = None,
        auth_results: Optional[dict] = None,
    ) -> None:
        """Print the main results table."""
        if not endpoints:
            self.console.print(
                "\n[yellow]No API endpoints discovered.[/yellow]\n"
            )
            return

        table = Table(
            title="[bold white]Discovered API Endpoints[/bold white]",
            title_justify="left",
            box=box.ROUNDED,
            border_style="cyan",
            header_style="bold white on #1a1a2e",
            show_lines=True,
            padding=(0, 1),
        )

        table.add_column("#", style="dim", width=4, justify="right")
        table.add_column("Endpoint", style="white", min_width=30, max_width=60)
        table.add_column("Method", justify="center", width=8)
        table.add_column("Schema / Params", min_width=20, max_width=40)

        if probe_results is not None:
            table.add_column("Status", justify="center", width=8)
            table.add_column("Length", justify="right", width=8)
            table.add_column("Time", justify="right", width=8)

        if auth_results is not None:
            table.add_column("Auth", justify="center", width=14)

        table.add_column("Source", style="dim", max_width=25)

        for i, ep in enumerate(endpoints, 1):
            row = []

            # Index
            row.append(str(i))

            # Endpoint path
            row.append(f"[bold]{ep.path}[/bold]")

            # Method (color-coded)
            method_text = Text(ep.method, style=_method_style(ep.method))
            row.append(method_text)

            # Schema/Params
            if ep.parameters:
                schema_parts = []
                for k, v in list(ep.parameters.items())[:5]:
                    schema_parts.append(f"[dim]{k}:[/dim] {v}")
                if len(ep.parameters) > 5:
                    schema_parts.append(f"[dim]... +{len(ep.parameters) - 5} more[/dim]")
                row.append("\n".join(schema_parts))
            else:
                row.append("[dim]-[/dim]")

            # Probe results
            if probe_results is not None:
                probe_key = (ep.normalized, ep.method)
                probe = probe_results.get(probe_key)
                if probe:
                    if probe.error:
                        row.append(Text(probe.error, style="dim red"))
                        row.append(Text("-", style="dim"))
                        row.append(Text(f"{probe.response_time_ms}ms", style="dim"))
                    else:
                        status_text = Text(
                            str(probe.status_code),
                            style=_status_style(probe.status_code),
                        )
                        row.append(status_text)
                        row.append(
                            f"{probe.content_length:,}" if probe.content_length else "-"
                        )
                        row.append(f"{probe.response_time_ms}ms")
                else:
                    row.append(Text("-", style="dim"))
                    row.append(Text("-", style="dim"))
                    row.append(Text("-", style="dim"))

            # Auth results
            if auth_results is not None:
                auth_key = (ep.normalized, ep.method)
                auth = auth_results.get(auth_key)
                if auth:
                    auth_text = Text(
                        auth.classification,
                        style=_auth_style(auth.classification),
                    )
                    row.append(auth_text)
                else:
                    row.append(Text("-", style="dim"))

            # Source
            row.append(ep.source or "-")

            table.add_row(*row)

        self.console.print()
        self.console.print(table)
        self.console.print()

    # ------------------------------------------------------------------
    # Summary Panel
    # ------------------------------------------------------------------
    def print_summary(
        self,
        endpoints: list,
        probe_results: Optional[dict] = None,
        auth_results: Optional[dict] = None,
        scan_duration: float = 0,
        assets_fetched: int = 0,
    ) -> None:
        """Print summary statistics panel."""
        total = len(endpoints)

        # Method distribution
        method_counts: dict[str, int] = {}
        for ep in endpoints:
            method_counts[ep.method] = method_counts.get(ep.method, 0) + 1

        method_parts = []
        for method in ("GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"):
            count = method_counts.get(method, 0)
            if count > 0:
                method_parts.append(
                    f"[{_method_style(method)}]{method}[/{_method_style(method)}]: {count}"
                )

        # Status distribution (if probed)
        status_parts = []
        if probe_results:
            status_groups = {"2xx": 0, "3xx": 0, "4xx": 0, "5xx": 0, "err": 0}
            for probe in probe_results.values():
                if probe.error:
                    status_groups["err"] += 1
                elif 200 <= probe.status_code < 300:
                    status_groups["2xx"] += 1
                elif 300 <= probe.status_code < 400:
                    status_groups["3xx"] += 1
                elif 400 <= probe.status_code < 500:
                    status_groups["4xx"] += 1
                elif probe.status_code >= 500:
                    status_groups["5xx"] += 1

            if status_groups["2xx"]:
                status_parts.append(f"[green]2xx: {status_groups['2xx']}[/green]")
            if status_groups["3xx"]:
                status_parts.append(f"[yellow]3xx: {status_groups['3xx']}[/yellow]")
            if status_groups["4xx"]:
                status_parts.append(f"[yellow]4xx: {status_groups['4xx']}[/yellow]")
            if status_groups["5xx"]:
                status_parts.append(f"[red]5xx: {status_groups['5xx']}[/red]")
            if status_groups["err"]:
                status_parts.append(f"[dim]Errors: {status_groups['err']}[/dim]")

        # Auth distribution
        auth_parts = []
        if auth_results:
            auth_groups: dict[str, int] = {}
            for auth in auth_results.values():
                auth_groups[auth.classification] = (
                    auth_groups.get(auth.classification, 0) + 1
                )
            for classification, count in sorted(auth_groups.items()):
                style = _auth_style(classification)
                auth_parts.append(f"[{style}]{classification}: {count}[/{style}]")

        # Schema count
        schema_count = sum(1 for ep in endpoints if ep.parameters)

        # Build horizontal summary table
        from rich import box
        table = Table(
            title="[bold white]Scan Summary[/bold white]",
            title_justify="left",
            border_style="green",
            box=box.ROUNDED,
            padding=(0, 2),
            show_header=True,
            header_style="bold green"
        )
        
        table.add_column("Endpoints", justify="center")
        table.add_column("Assets Parsed", justify="center")
        table.add_column("Scan Duration", justify="center")
        if schema_count:
            table.add_column("With Schema", justify="center")
        table.add_column("Methods", justify="center")
        if status_parts:
            table.add_column("Status Codes", justify="center")
        if auth_parts:
            table.add_column("Auth Analysis", justify="center")
            
        row = [str(total), str(assets_fetched), f"{scan_duration:.1f}s"]
        if schema_count:
            row.append(str(schema_count))
        row.append(" | ".join(method_parts) if method_parts else "-")
        if status_parts:
            row.append(" | ".join(status_parts))
        if auth_parts:
            row.append(" | ".join(auth_parts))
            
        table.add_row(*row)
        self.console.print(table)
        self.console.print()

    # ------------------------------------------------------------------
    # JSON Export
    # ------------------------------------------------------------------
    def export_json(
        self,
        filepath: str,
        target: str,
        endpoints: list,
        scan_duration: float,
        probe_results: Optional[dict] = None,
        auth_results: Optional[dict] = None,
        probe_enabled: bool = False,
        cookie_provided: bool = False,
    ) -> None:
        """Export scan results to a JSON file."""
        output = {
            "scan_metadata": {
                "target": target,
                "scan_date": datetime.datetime.now(
                    datetime.timezone.utc
                ).isoformat(),
                "tool_version": __version__,
                "total_endpoints": len(endpoints),
                "scan_duration_seconds": round(scan_duration, 2),
                "probe_enabled": probe_enabled,
                "auth_cookie_provided": cookie_provided,
            },
            "endpoints": [],
        }

        for ep in endpoints:
            entry = {
                "url": ep.path,
                "normalized_url": ep.normalized,
                "method": ep.method,
                "source": ep.source,
                "confidence": ep.confidence,
            }

            # Schema
            if ep.parameters:
                entry["schema"] = ep.parameters

            # Probe results
            if probe_results:
                probe_key = (ep.normalized, ep.method)
                probe = probe_results.get(probe_key)
                if probe:
                    entry["probe"] = {
                        "status_code": probe.status_code,
                        "content_length": probe.content_length,
                        "response_time_ms": probe.response_time_ms,
                        "error": probe.error,
                        "headers": probe.headers if probe.headers else None,
                    }

            # Auth results
            if auth_results:
                auth_key = (ep.normalized, ep.method)
                auth = auth_results.get(auth_key)
                if auth:
                    entry["auth"] = {
                        "classification": auth.classification,
                        "with_cookie_status": auth.with_cookie_status,
                        "without_cookie_status": auth.without_cookie_status,
                        "with_cookie_length": auth.with_cookie_length,
                        "without_cookie_length": auth.without_cookie_length,
                        "detail": auth.detail,
                    }

            output["endpoints"].append(entry)

        # Write to file
        path = Path(filepath)
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(output, f, indent=2, ensure_ascii=False)

        self.console.print(
            f"[bold green][+][/bold green] Results saved to: "
            f"[bold]{filepath}[/bold]\n"
        )

    # ------------------------------------------------------------------
    # Phase Headers
    # ------------------------------------------------------------------
    def print_phase(self, phase_num: int, title: str) -> None:
        """Print a scan phase header."""
        text = f"PHASE {phase_num}: {title}".upper()
        self.console.print(f"\n[bold cyan]{text}[/bold cyan]")

    def print_info(self, message: str) -> None:
        """Print an info message."""
        self.console.print(f"  [cyan][i][/cyan]  {message}")

    def print_success(self, message: str) -> None:
        """Print a success message."""
        self.console.print(f"  [green][+][/green]  {message}")

    def print_warning(self, message: str) -> None:
        """Print a warning message."""
        self.console.print(f"  [yellow][!][/yellow]  {message}")

    def print_error(self, message: str) -> None:
        """Print an error message."""
        self.console.print(f"  [red][-][/red]  {message}")
