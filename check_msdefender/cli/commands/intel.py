"""Threat intelligence commands for CLI: ``intel update`` refreshes the RCE cache."""

# pyright: reportUnusedFunction=false

import configparser
import sys
from typing import Any

import click

from check_msdefender.core.config import get_intel_dir, get_intel_timeout, load_config
from check_msdefender.services.intel_service import IntelUpdater

_DEFAULT_CONFIG = "check_msdefender.ini"


def _load_optional_config(config: str) -> configparser.ConfigParser:
    """
    Load the configuration; ``intel update`` needs no Defender credentials, so it may go without.

    A file named explicitly with -c must exist; only the default name may be absent.

    Raises:
        FileNotFoundError: the configuration file named with -c does not exist.
    """
    try:
        return load_config(config)
    except FileNotFoundError:
        if config != _DEFAULT_CONFIG:
            raise
        return configparser.ConfigParser()


def register_intel_commands(main_group: Any) -> None:
    """Register the intel command group with the main CLI group."""

    @main_group.group("intel")
    def intel_group() -> None:
        """Manage the threat intelligence cache used by 'vulnerabilities --rce'."""

    @intel_group.command("update")
    @click.option(
        "-c", "--config", default=_DEFAULT_CONFIG, help="Configuration file path"
    )
    @click.option(
        "--intel-dir", default=None, help="Cache directory (default: [intel] dir)."
    )
    def intel_update_cmd(config: str, intel_dir: str | None) -> None:
        """
        Download the MSRC RCE list and the CISA KEV catalog into the cache.

        Run it once a day from a single cron on the Nagios server; the checks only read the cache.
        Exit code 0 when both sources succeed, 1 when one fails (its previous file is kept), 2 when
        both fail.
        """
        try:
            cfg = _load_optional_config(config)
            updater = IntelUpdater(
                get_intel_dir(cfg, intel_dir), timeout=get_intel_timeout(cfg)
            )
            code, line = updater.update()
        except Exception as e:  # noqa: BLE001
            print(f"intel update: {e}")
            sys.exit(2)
        print(line)
        sys.exit(code)
