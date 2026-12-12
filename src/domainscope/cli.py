
from importlib.metadata import version

import typer

from domainscope.checks.dns import DnsCheck, DEFAULT_TYPES
from domainscope.exceptions import InvalidTargetError, InvalidRecordTypeError
from domainscope.helpers.findings import Severity
from domainscope.helpers.log import default_log_path, setup_logging, size_warning
from domainscope.helpers.printer import Printer
from domainscope.render.dns import render_dns

app = typer.Typer(no_args_is_help=True)


def _version_callback(value: bool):
    if value:
        print(f"Domain Scope {version('domainscope')}")
        raise typer.Exit()


@app.callback()
def main(
    show_version: bool = typer.Option(
        False, "--version", "-V", callback=_version_callback, is_eager=True,
        help="Show the version and exit.")):
    """Domain Scoping Tool, offering a variety of utilities helping
    the system administrator or hosting engineer/technician"""
    log_path = default_log_path()
    setup_logging(log_path)
    warning = size_warning(log_path)
    if warning:
        typer.echo(warning, err=True)  # stderr, so it never mixes into the command's output




@app.command()
def dns(
    domain: str = typer.Argument(..., help="Domain or URL to look up."),
    record_types: list[str] | None = typer.Option(
        None, "--type", "-t", help="Record type to query (repeatable). Default: the common types."),
    verbose: int = typer.Option(0, "--verbose", "-v", count=True, help="More detail (-v shows TTLs)."),
    no_findings: bool = typer.Option(False, "--no-findings", help="Hide the findings section."),
):
    """Look up a domain's DNS records."""
    try:
        result = DnsCheck(domain).run(tuple(record_types) if record_types else DEFAULT_TYPES)
    except (InvalidTargetError, InvalidRecordTypeError) as e:
        raise typer.BadParameter(str(e))  # Typer prints it as a usage error, exit code 2

    printer = Printer()
    printer.target(result.target.host)
    render_dns(result, printer, verbosity=verbose, show_findings=not no_findings)
    problems = any(finding.severity is not Severity.INFO for finding in result.findings)
    raise typer.Exit(1 if problems else 0)
