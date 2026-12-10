"""Vulnerability commands for CLI."""

# pyright: reportUnusedFunction=false

import configparser
import sys
from typing import Any

import click

from check_msdefender.cli.decorators import common_options
from check_msdefender.core.auth import get_authenticator
from check_msdefender.core.config import (
    get_intel_dir,
    get_intel_max_age_days,
    get_timeout,
    load_config,
)
from check_msdefender.core.defender import DefenderClient
from check_msdefender.core.exceptions import ConfigurationError
from check_msdefender.core.nagios import NagiosPlugin
from check_msdefender.services.exposure_file import load_exposure
from check_msdefender.services.intel_service import load_intel
from check_msdefender.services.vulnerabilities_service import (
    RceOptions,
    VulnerabilitiesService,
)

_RCE_HELP = (
    "Qualify the remote code executions (MSRC) an attacker can reach from the Internet: "
    "CRITICAL for a pre-auth RCE on a published port or an actively exploited one (CISA KEV). "
    "Reads the cache 'intel update' writes; -W/-C then have no default and only apply to the score."
)

_EXPOSURE_HELP = (
    "File of 'publish <host> <tcp|udp>/<port>|any' and 'mitigate <host> <CVE> <label>' lines "
    "(host is an fnmatch pattern compared to -d). Without it, no port is published."
)

_INTEL_DIR_HELP = "RCE intel cache directory (default: [intel] dir, else /var/cache/check_msdefender)."


def _rce_options(
    cfg: configparser.ConfigParser, exposure_file: str | None, intel_dir: str | None
) -> RceOptions:
    """Read the intel cache and the exposure file; both fail before any call to Defender."""
    intel = load_intel(get_intel_dir(cfg, intel_dir))
    exposure = load_exposure(exposure_file) if exposure_file else None
    return RceOptions(
        intel=intel, exposure=exposure, max_age_days=get_intel_max_age_days(cfg)
    )


def _check_vulnerabilities(
    config: str,
    verbose: int,
    machine_id: str | None,
    dns_name: str | None,
    thresholds: tuple[float | None, float | None],
    rce: bool,
    exposure_file: str | None,
    intel_dir: str | None,
) -> int:
    """Run the vulnerabilities check and return its Nagios exit code."""
    if not rce and (exposure_file or intel_dir):
        raise ConfigurationError("--exposure-file and --intel-dir require --rce")
    cfg = load_config(config)
    rce_options = _rce_options(cfg, exposure_file, intel_dir) if rce else None
    client = DefenderClient(
        get_authenticator(cfg), timeout=get_timeout(cfg), verbose_level=verbose
    )
    service = VulnerabilitiesService(client, verbose_level=verbose, rce=rce_options)
    warning, critical = thresholds
    return NagiosPlugin(service, "vulnerabilities").check(
        machine_id=machine_id,
        dns_name=dns_name,
        warning=warning,
        critical=critical,
        verbose=verbose,
    )


def register_vulnerability_commands(main_group: Any) -> None:
    """Register vulnerability commands with the main CLI group."""

    @main_group.command("vulnerabilities")
    @common_options
    @click.option("--rce", is_flag=True, help=_RCE_HELP)
    @click.option("--exposure-file", default=None, help=_EXPOSURE_HELP)
    @click.option("--intel-dir", default=None, help=_INTEL_DIR_HELP)
    def vulnerabilities_cmd(
        config: str,
        verbose: int,
        machine_id: str | None,
        dns_name: str | None,
        warning: float | None,
        critical: float | None,
        rce: bool,
        exposure_file: str | None,
        intel_dir: str | None,
    ) -> None:
        """Check vulnerability score for Microsoft Defender."""
        # With --rce the RCE levels decide; the score thresholds apply only when given.
        if not rce:
            warning = warning if warning is not None else 50
            critical = critical if critical is not None else 500

        try:
            result = _check_vulnerabilities(
                config,
                verbose,
                machine_id,
                dns_name,
                (warning, critical),
                rce,
                exposure_file,
                intel_dir,
            )
            sys.exit(result)
        except Exception as e:  # noqa: BLE001
            print(f"UNKNOWN: {e}")
            sys.exit(3)
