"""
CLI entry point for the APISonar.

Usage:
  # Interactive mode
  python -m api_scanner.main

  # CLI mode
  python -m api_scanner.main -t https://target.com [options]
"""

import sys
import os
import asyncio
import argparse
import warnings
import shlex
from urllib.parse import urlparse

from rich.console import Console

from api_scanner import __version__
from api_scanner.scanner import Scanner
from api_scanner.output import OutputFormatter


class SafeArgumentParser(argparse.ArgumentParser):
    """Argument parser that doesn't call sys.exit() so it works in a shell."""
    def exit(self, status=0, message=None):
        if message:
            self._print_message(message, sys.stderr)
        # Always raise to abort parsing so it doesn't proceed to validation
        raise ValueError(message)

    def error(self, message):
        self.print_usage(sys.stderr)
        raise ValueError(message)

    def print_help(self, file=None):
        """Override help to print a beautiful rich table."""
        from rich.console import Console
        from rich.table import Table
        console = Console()
        
        table = Table(box=None, header_style="bold cyan", padding=(0, 2))
        table.add_column("Commands", style="bold white")
        table.add_column("Type", style="cyan")
        table.add_column("Default", style="dim")
        table.add_column("Description")
        
        table.add_row("-t, --target", "string", "Required", "Target URL or wildcard domain (e.g., https://target.com)")
        table.add_row("-c, --cookie", "string", "None", "Session/Cookie string for authenticated scanning")
        table.add_row("-o, --output", "string", "None", "Path to save results as a JSON file")
        table.add_row("--delay", "float", "0", "Delay in seconds between requests")
        table.add_row("--probe", "flag", "False", "Actively send baseline requests for liveness checking")
        table.add_row("--fuzz", "flag", "False", "Enable directory fuzzing with built-in wordlist")
        table.add_row("--threads", "int", "50", "Maximum concurrent connections")
        table.add_row("--timeout", "int", "15", "Request timeout in seconds")
        table.add_row("--user-agent", "string", "None", "Custom User-Agent header string")
        table.add_row("-h, --help", "flag", "None", "Show this help message")
        table.add_row("-v, --version", "flag", "None", "Show program's version number")

        console.print("\n[bold white]usage:[/bold white] \\[-h] \\[-t \\[[cyan]string[/cyan]]] \\[-c \\[[cyan]string[/cyan]]] \\[-o \\[[cyan]string[/cyan]]] \\[--delay \\[[cyan]float[/cyan]]] \\[--probe] \\[--fuzz] \\[--threads \\[[cyan]int[/cyan]]] \\[--timeout \\[[cyan]int[/cyan]]] \\[--user-agent \\[[cyan]string[/cyan]]] \\[-v]")
        console.print("\n[bold cyan]Options:[/bold cyan]")
        console.print(table)
        console.print("\n[bold cyan]Examples:[/bold cyan]")
        console.print("  apisonar -t https://example.com")
        console.print("  apisonar -t https://example.com --probe -o results.json")
        console.print("  apisonar -t https://example.com -c \"session=abc\" --probe")
        console.print("  apisonar -t '*.example.com' --probe --fuzz")
        console.print("  apisonar -t https://example.com --delay 1.5 --threads 100 --timeout 30")
        console.print("  apisonar -t https://example.com --user-agent \"Mozilla/5.0 (Windows NT 10.0; Win64; x64)\"\n")


def build_parser(interactive: bool = False) -> argparse.ArgumentParser:
    """Build the CLI argument parser."""
    parser_class = SafeArgumentParser if interactive else argparse.ArgumentParser
    parser = parser_class(
        prog="apisonar",
        add_help=False, # We handle help manually now
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )

    # Required
    parser.add_argument("-t", "--target", required=True, type=str)
    parser.add_argument("-c", "--cookie", type=str, default=None)
    parser.add_argument("-o", "--output", type=str, default=None)
    parser.add_argument("--delay", type=float, default=0)
    parser.add_argument("--probe", action="store_true", default=False)
    parser.add_argument("--fuzz", action="store_true", default=False)
    parser.add_argument("--threads", type=int, default=50)
    parser.add_argument("--timeout", type=int, default=15)
    parser.add_argument("--user-agent", type=str, default=None)
    parser.add_argument("-h", "--help", action="help")
    parser.add_argument(
        "-v",
        "--version",
        action="version",
        version=f"%(prog)s v{__version__}",
    )

    return parser


def run_scan(args: argparse.Namespace, console: Console, interactive: bool = False) -> None:
    """Execute the scanning logic."""
    target = args.target.strip()
    if not target:
        console.print("[red][ERROR]: Target URL is required.[/red]")
        return
        
    if args.cookie is not None:
        if not (args.cookie.startswith("'") and args.cookie.endswith("'")):
            console.print("[red][ERROR]: Cookie must be inside single quotes ('').[/red]")
            return
        args.cookie = args.cookie[1:-1]
        
    if args.user_agent is not None:
        if not (args.user_agent.startswith("'") and args.user_agent.endswith("'")):
            console.print("[red][ERROR]: User-Agent must be inside single quotes ('').[/red]")
            return
        args.user_agent = args.user_agent[1:-1]
        
    # URL Validation
    if target.startswith("*."):
        domain_part = target[2:]
        if "." not in domain_part and domain_part != "localhost":
            console.print("[red][ERROR]: Invalid wildcard domain. Expected format: *.target.com[/red]")
            return
    else:
        if not target.startswith(("http://", "https://")):
            console.print("[red][ERROR]: Target must start with http:// or https://[/red]")
            return
            
        parsed = urlparse(target)
        if not parsed.netloc:
            console.print("[red][ERROR]: Invalid URL format.[/red]")
            return
            
        domain = parsed.netloc.split(":")[0]
        # Must have a TLD (dot) or be localhost / internal IP
        if "." not in domain and domain != "localhost" and not domain.replace(".", "").isdigit():
            console.print(f"[red][ERROR]: '{domain}' does not appear to be a valid domain (missing TLD).[/red]")
            return

    # Suppress SSL warnings
    warnings.filterwarnings("ignore", message=".*SSL.*")
    warnings.filterwarnings("ignore", category=DeprecationWarning)

    # Create scanner
    scanner = Scanner(
        target=target,
        cookie=args.cookie,
        output=args.output,
        delay=args.delay,
        probe=args.probe,
        fuzz=args.fuzz,
        threads=args.threads,
        timeout=args.timeout,
        user_agent=args.user_agent,
    )

    # Run
    try:
        if sys.platform == "win32":
            # Windows event loop policy for aiohttp compatibility
            asyncio.set_event_loop_policy(
                asyncio.WindowsSelectorEventLoopPolicy()
            )
        asyncio.run(scanner.run(interactive=interactive))
    except KeyboardInterrupt:
        console.print("\n[yellow][!] Scan interrupted by user.[/yellow]")
        # Still output partial results if we have any
        if scanner.endpoints:
            console.print(
                f"[dim]Partial results: {len(scanner.endpoints)} "
                f"endpoints discovered before interruption.[/dim]"
            )
            if args.output:
                try:
                    scanner.formatter.export_json(
                        filepath=args.output,
                        target=target,
                        endpoints=scanner.endpoints,
                        scan_duration=0,
                        probe_results=scanner.probe_results,
                        auth_results=scanner.auth_results,
                        probe_enabled=args.probe,
                        cookie_provided=bool(args.cookie),
                    )
                except Exception:
                    pass
    except Exception as exc:
        console.print(f"\n[red][ERROR]: {exc}[/red]")


def interactive_shell(console: Console) -> None:
    """Launch the interactive Metasploit-style shell."""
    formatter = OutputFormatter(console)
    formatter.print_banner()
    
    parser = build_parser(interactive=True)
    
    while True:
        try:
            # Provide the prompt
            user_input = console.input("[bold cyan]Command >[/bold cyan] ").strip()
            if not user_input:
                continue
                
            if user_input.lower() in ("exit", "quit", "q"):
                break
                
            if user_input.lower() in ("help", "?"):
                parser.print_help()
                continue
                
            if user_input.lower() == "clear":
                os.system("cls" if os.name == "nt" else "clear")
                formatter.print_banner()
                continue

            try:
                # Pre-validate inputs to catch format errors before argparse
                raw_tokens = shlex.split(user_input, posix=False)
                input_valid = True
                for i, token in enumerate(raw_tokens):
                    if token in ("-c", "--cookie"):
                        if i + 1 < len(raw_tokens):
                            val = raw_tokens[i+1]
                            if not (val.startswith("'") and val.endswith("'")):
                                console.print("[red][ERROR]: Cookie must be inside single quotes ('').[/red]")
                                input_valid = False
                                break
                    elif token in ("--user-agent",):
                        if i + 1 < len(raw_tokens):
                            val = raw_tokens[i+1]
                            if not (val.startswith("'") and val.endswith("'")):
                                console.print("[red][ERROR]: User-Agent must be inside single quotes ('').[/red]")
                                input_valid = False
                                break
                    elif token in ("--threads",):
                        if i + 1 < len(raw_tokens):
                            val = raw_tokens[i+1]
                            try:
                                int(val)
                            except ValueError:
                                console.print("[red][ERROR]: Threads must be a valid integer.[/red]")
                                input_valid = False
                                break
                    elif token in ("--timeout",):
                        if i + 1 < len(raw_tokens):
                            val = raw_tokens[i+1]
                            try:
                                int(val)
                            except ValueError:
                                console.print("[red][ERROR]: Timeout must be a valid integer.[/red]")
                                input_valid = False
                                break

                if not input_valid:
                    continue

                # Parse arguments using shlex
                args = parser.parse_args(shlex.split(user_input))
                
                # Override cookie and user-agent to preserve literal quotes for validation in run_scan
                for i, token in enumerate(raw_tokens):
                    if token in ("-c", "--cookie"):
                        if i + 1 < len(raw_tokens):
                            args.cookie = raw_tokens[i+1]
                    elif token in ("--user-agent",):
                        if i + 1 < len(raw_tokens):
                            args.user_agent = raw_tokens[i+1]
                            
                run_scan(args, console, interactive=True)
            except ValueError:
                # Argument error (already printed by parser)
                pass
            except Exception as e:
                console.print(f"[red][ERROR]: {e}[/red]")
                
        except KeyboardInterrupt:
            # Catch Ctrl+C in shell loop without killing the program
            console.print("\n[yellow]Type 'exit' to quit[/yellow]")
        except EOFError:
            break


def main() -> None:
    """Main entry point."""
    console = Console()

    # If args were passed via CLI, run single-shot mode
    if len(sys.argv) > 1:
        parser = build_parser(interactive=False)
        args = parser.parse_args()
        run_scan(args, console, interactive=False)
    else:
        # Otherwise, launch the interactive shell
        interactive_shell(console)


if __name__ == "__main__":
    main()
