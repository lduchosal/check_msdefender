"""Products commands for CLI."""

# pyright: reportUnusedFunction=false

import configparser
import sys
from typing import Any

import click

from check_msdefender.cli.decorators import common_options
from check_msdefender.core.auth import get_authenticator
from check_msdefender.core.config import (
    get_timeout,
    get_verify_command,
    get_verify_timeout,
    load_config,
)
from check_msdefender.core.defender import DefenderClient
from check_msdefender.core.nagios import NagiosPlugin
from check_msdefender.core.path_probe import CommandPathProbe
from check_msdefender.services.products_exclusions import (
    ProductsExclusions,
    load_exclusions,
)
from check_msdefender.services.products_service import ProductsService
from check_msdefender.services.products_verifier import ProductsVerifier

_VERIFY_HELP = (
    "Ask the host whether the paths Defender reports still exist, and drop the "
    "products it no longer confirms (removed, or already upgraded). Anything the "
    "host cannot answer for stays counted."
)

_VERIFY_HOST_HELP = (
    "Name the probe should dial, when the monitoring server does not reach the "
    "machine under the name Defender knows it by (a Nagios alias, for instance). "
    "Defaults to the Defender name."
)

_EXCLUDE_HELP = (
    "File of '<product glob> <path glob>' rules, one per line ('#' comments). A product "
    "leaves the score only when every path Defender reports for it matches a rule; an "
    "unreadable file or an invalid rule ends the check UNKNOWN."
)


def _build_verifier(
    cfg: configparser.ConfigParser,
    verify_paths: bool,
    verbose: int,
    verify_host: str | None = None,
) -> ProductsVerifier | None:
    """Build the path verifier when the check was asked to confirm what it reports."""
    if not verify_paths:
        return None
    probe = CommandPathProbe(
        get_verify_command(cfg), get_verify_timeout(cfg), verbose_level=verbose
    )
    return ProductsVerifier(probe, verbose_level=verbose, host_override=verify_host)


def _check_products(
    config: str,
    verbose: int,
    machine_id: str | None,
    dns_name: str | None,
    warning: float,
    critical: float,
    verify_paths: bool,
    verify_host: str | None,
    exclude_file: str | None = None,
) -> int:
    """Run the products check and return its Nagios exit code."""
    # Read before any API call: a broken exclusion file is a configuration error, and
    # must end UNKNOWN rather than silently count everything.
    exclusions: ProductsExclusions | None = (
        load_exclusions(exclude_file) if exclude_file else None
    )
    cfg = load_config(config)
    client = DefenderClient(
        get_authenticator(cfg), timeout=get_timeout(cfg), verbose_level=verbose
    )
    service = ProductsService(
        client,
        verbose_level=verbose,
        verifier=_build_verifier(cfg, verify_paths, verbose, verify_host),
        exclusions=exclusions,
    )
    return NagiosPlugin(service, "products").check(
        machine_id=machine_id,
        dns_name=dns_name,
        warning=warning,
        critical=critical,
        verbose=verbose,
    )


def register_products_commands(main_group: Any) -> None:
    """Register products commands with the main CLI group."""

    @main_group.command("products")
    @common_options
    @click.option("--verify-paths", is_flag=True, help=_VERIFY_HELP)
    @click.option("--verify-host", default=None, help=_VERIFY_HOST_HELP)
    @click.option("--exclude-file", default=None, help=_EXCLUDE_HELP)
    def products_cmd(
        config: str,
        verbose: int,
        machine_id: str | None,
        dns_name: str | None,
        warning: float | None,
        critical: float | None,
        verify_paths: bool,
        verify_host: str | None,
        exclude_file: str | None,
    ) -> None:
        """Check installed products for Microsoft Defender."""
        # Trigger warning on any high/medium severity, critical on any critical one.
        warning = warning if warning is not None else 1
        critical = critical if critical is not None else 1

        try:
            result = _check_products(
                config,
                verbose,
                machine_id,
                dns_name,
                warning,
                critical,
                verify_paths,
                verify_host,
                exclude_file,
            )
            sys.exit(result)
        except Exception as e:  # noqa: BLE001
            print(f"UNKNOWN: {e}")
            sys.exit(3)
