"""Nagios plugin implementation."""

import traceback
from itertools import starmap
from typing import Any

import nagiosplugin

from check_msdefender.core.exceptions import CheckMSDefenderError


class DefenderScalarContext(nagiosplugin.ScalarContext):
    """Custom scalar context with modified threshold logic for detail command."""

    def __init__(
        self,
        name: str,
        warning: float | None = None,
        critical: float | None = None,
    ) -> None:
        """Initialize with custom threshold logic."""
        # Store original values to know what was actually set
        self._original_warning = warning
        self._original_critical = critical
        # nagiosplugin's Range() coerces a falsy spec to '' (no threshold),
        # so a numeric 0 threshold would be silently dropped. Pass the
        # thresholds as strings: Range("0") parses to the 0:0 range.
        super().__init__(
            name,
            str(warning) if warning is not None else None,
            str(critical) if critical is not None else None,
        )

    def evaluate(
        self, metric: nagiosplugin.Metric, resource: nagiosplugin.Resource
    ) -> nagiosplugin.Result:
        """Evaluate metric against thresholds with <= logic for detail command."""
        if self.name == "found":
            # For detail command, use <= threshold logic (not < threshold)
            # Use original values instead of Range objects for threshold comparison
            critical_val = self._original_critical
            warning_val = self._original_warning

            # Check most restrictive threshold first
            warning_triggered = (
                self._original_warning is not None
                and warning_val is not None
                and metric.value <= warning_val
            )
            critical_triggered = (
                self._original_critical is not None
                and critical_val is not None
                and metric.value <= critical_val
            )

            if critical_triggered and warning_triggered:
                # Both triggered - determine priority based on which threshold is more restrictive
                # For this application, choose the threshold that equals the metric value
                if warning_val == metric.value:
                    return self.result_cls(
                        nagiosplugin.Warn,
                        f"{metric.name} is {metric.value} (outside range {warning_val}:)",
                        metric,
                    )
                else:
                    # If no exact match, use the more severe one (critical)
                    return self.result_cls(
                        nagiosplugin.Critical,
                        f"{metric.name} is {metric.value} (outside range {critical_val}:)",
                        metric,
                    )
            elif critical_triggered:
                return self.result_cls(
                    nagiosplugin.Critical,
                    f"{metric.name} is {metric.value} (outside range {critical_val}:)",
                    metric,
                )
            elif warning_triggered:
                return self.result_cls(
                    nagiosplugin.Warn,
                    f"{metric.name} is {metric.value} (outside range {warning_val}:)",
                    metric,
                )
            else:
                return self.result_cls(nagiosplugin.Ok, None, metric)
        else:
            # For other commands, use standard threshold logic
            return super().evaluate(metric, resource)


class ForcedStateContext(nagiosplugin.ScalarContext):
    """A graphed metric whose state the service decided (a stale cache is a WARNING, say)."""

    def __init__(self, name: str, state: int) -> None:
        """Initialize with the metric name and the Nagios state code it must evaluate to."""
        super().__init__(name)
        self.state = state

    def evaluate(
        self, metric: nagiosplugin.Metric, resource: nagiosplugin.Resource
    ) -> nagiosplugin.Result:
        """Return the forced state, whatever the value."""
        del resource  # required by the nagiosplugin.Context interface, unused here
        return self.result_cls(
            _STATES.get(self.state, nagiosplugin.Unknown), None, metric
        )


_STATES = {
    0: nagiosplugin.Ok,
    1: nagiosplugin.Warn,
    2: nagiosplugin.Critical,
    3: nagiosplugin.Unknown,
}


def _extra_context(name: str, state: int | None) -> nagiosplugin.ScalarContext:
    """Return the context of a side metric: plain, or with the state the service forced."""
    if state is None:
        return nagiosplugin.ScalarContext(name)
    return ForcedStateContext(name, state)


class DefenderSummary(nagiosplugin.Summary):
    """Custom summary class for detailed Nagios output."""

    def __init__(self, details: list[str] | None) -> None:
        """Initialize with detailed output lines."""
        self.details = details or []

    def ok(self, results: nagiosplugin.Results) -> str:
        """Return detailed output for OK state."""
        del results  # required by the nagiosplugin.Summary interface, unused here
        return self._format_details()

    def problem(self, results: nagiosplugin.Results) -> str:
        """Return detailed output for problem states (WARNING, CRITICAL)."""
        del results  # required by the nagiosplugin.Summary interface, unused here
        return self._format_details()

    def _format_details(self) -> str:
        """Format details for output."""
        if not self.details:
            return ""
        return "\n" + "\n".join(self.details)


class NagiosPlugin:
    """Nagios plugin for Microsoft Defender monitoring."""

    def __init__(self, service: Any, command_name: str) -> None:
        """Initialize with a service and command name."""
        self.service = service
        self.command_name = command_name

    def check(
        self,
        machine_id: str | None = None,
        dns_name: str | None = None,
        warning: float | None = None,
        critical: float | None = None,
        verbose: int = 0,
    ) -> int:
        """Execute the check and return Nagios exit code."""
        try:
            result = self.service.get_result(machine_id=machine_id, dns_name=dns_name)
            check = self._build_check(result, warning, critical)

            # Run the check and return the exit code instead of exiting.
            # This mirrors Check.main() but stops short of Runtime.sysexit(),
            # so we never have to swallow the SystemExit it would raise.
            # nagiosplugin ships no type hints, hence the Any handle.
            runtime: Any = nagiosplugin.Runtime()
            runtime.verbose = verbose
            runtime.run(check)
            print(str(runtime.output), end="")
            return int(runtime.exitcode)

        except CheckMSDefenderError as e:
            # An anticipated failure (API down, host unknown, bad config) already
            # carries a one-line explanation; a stack trace would only bury it.
            print(f"UNKNOWN: {e}")
            return 3
        except Exception as e:  # noqa: BLE001
            print(f"UNKNOWN: {e}\n{traceback.format_exc()}")
            return 3

    def _build_check(
        self, result: Any, warning: float | None, critical: float | None
    ) -> nagiosplugin.Check:
        """Turn a service result into a nagiosplugin Check: metrics, contexts and summary."""
        # Side metrics carry context the thresholds must not react to (the raw score
        # before path verification, what it excluded). Plain ScalarContexts: they are
        # graphed, they never change the status -- unless the service forces a state.
        extra: list[tuple[str, float]] = result.get("metrics", [])
        # Metrics with thresholds of their own (vulnerabilities --rce: rce_critical > 0 is
        # CRITICAL whatever the score), and states forced on a metric without a threshold.
        bounded: list[tuple[str, float, float | None, float | None]] = result.get(
            "bounded_metrics", []
        )
        states: dict[str, int] = result.get("metric_states", {})

        # Use 'found' as context name for detail command, otherwise use command name
        context_name = "found" if self.command_name == "detail" else self.command_name
        return nagiosplugin.Check(
            DefenderResource(
                self.command_name,
                result["value"],
                [(name, metric) for name, metric, _, _ in bounded] + extra,
            ),
            DefenderScalarContext(context_name, warning, critical),
            *[
                DefenderScalarContext(name, warn, crit)
                for name, _, warn, crit in bounded
            ],
            *[_extra_context(name, states.get(name)) for name, _ in extra],
            DefenderSummary(result.get("details", [])),
        )


class DefenderResource(nagiosplugin.Resource):
    """Defender resource for getting values with custom service name."""

    def __init__(
        self,
        command_name: str,
        value: float,
        extra: list[tuple[str, float]] | None = None,
    ) -> None:
        """Initialize with the service command name and the values to report."""
        super().__init__()
        self.command_name = command_name
        self.value = value
        self.extra = extra or []

    @property
    def name(self) -> str:
        """Return custom service name."""
        return "DEFENDER"

    def probe(self) -> list[nagiosplugin.Metric]:
        """Return metrics for the Nagios check."""
        # Use 'found' as metric name for detail command, otherwise use command name
        metric_name = "found" if self.command_name == "detail" else self.command_name
        metrics = [nagiosplugin.Metric(metric_name, self.value)]
        metrics.extend(starmap(nagiosplugin.Metric, self.extra))
        return metrics
