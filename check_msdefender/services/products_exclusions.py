r"""
Take out of the products score the copies only their vendor can update.

Defender files every libcrypto/libssl DLL under the product ``openssl``, whatever software ships
it. Many of those copies sit in Microsoft components (winsxs, Office Click-to-Run, WindowsApps,
OneDrive) that only Microsoft can patch, or in caches and leftovers in user profiles. The operator
lists them in an exclusion file, one rule per line::

    # <product glob>  <path glob>
    openssl  *\windows\winsxs\*

The filter acts on paths, not products, and stays conservative -- the same principle as
``--verify-paths``: a product leaves the score only when *every* path Defender reports for it
matches a rule. One path outside the rules and the whole product counts; an entry Defender gave no
path for is never excluded.
"""

from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass
from pathlib import Path

from check_msdefender.core.exceptions import ConfigurationError
from check_msdefender.core.models import SoftwareEntry

# A '#' opens a comment at the start of a line or after whitespace, so that a path glob can
# still name a directory such as "c#\" without being cut short.
_COMMENT = re.compile(r"(?:^|\s)#.*$")

_TOP_EXCLUDED = 10


@dataclass(frozen=True)
class ExclusionRule:
    """One line of the exclusion file: a product glob and a path glob, both case-insensitive."""

    product: str
    path: str
    line: int

    def matches(self, product: str, path: str) -> bool:
        r"""
        Return True when this rule covers that path of that product.

        fnmatch is used on lowercased strings with fnmatchcase, so the comparison ignores case on
        every platform, and '\' stays a literal character: it is never an escape.
        """
        return fnmatch.fnmatchcase(
            product.lower(), self.product
        ) and fnmatch.fnmatchcase(path.lower(), self.path)

    def __str__(self) -> str:
        """Return the rule as the operator wrote it, with its line number."""
        return f"{self.product} {self.path} (line {self.line})"


@dataclass(frozen=True)
class ExcludedEntry:
    """A software entry every path of which is covered by a rule, and the rule for each path."""

    rules: dict[str, ExclusionRule]

    def distinct_rules(self) -> list[ExclusionRule]:
        """Return the rules that played, in the order of the exclusion file."""
        return sorted(set(self.rules.values()), key=lambda rule: rule.line)


class ProductsExclusions:
    """The operator's exclusion rules, applied to the products a machine reports."""

    def __init__(self, rules: list[ExclusionRule], source: str = "") -> None:
        """Initialize with the parsed rules and the file they were read from."""
        self.rules = rules
        self.source = source

    def match(self, entry: SoftwareEntry) -> ExcludedEntry | None:
        """
        Return the exclusion of one software entry, None when the entry stays counted.

        Every disk and registry path must be covered by a rule whose product glob names the entry;
        an entry without any path is never excluded.
        """
        paths = sorted(entry["paths"]) + sorted(entry["registryPaths"])
        if not paths:
            return None
        rules: dict[str, ExclusionRule] = {}
        for path in paths:
            rule = self._rule_for(entry["name"], path)
            if rule is None:
                return None
            rules[path] = rule
        return ExcludedEntry(rules)

    def _rule_for(self, product: str, path: str) -> ExclusionRule | None:
        """Return the first rule covering that path of that product."""
        return next((rule for rule in self.rules if rule.matches(product, path)), None)


def load_exclusions(path: str) -> ProductsExclusions:
    """
    Read and parse an exclusion file.

    Raises:
        ConfigurationError: the file cannot be read, or one of its lines is not a rule. The check
            must then end UNKNOWN: silently falling back to "nothing excluded" would raise the
            score of every host with no explanation.
    """
    try:
        text = Path(path).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise ConfigurationError(f"exclude file {path}: cannot read: {exc}") from exc
    return ProductsExclusions(parse_exclusions(text, path), source=path)


def parse_exclusions(text: str, source: str = "<exclude file>") -> list[ExclusionRule]:
    """
    Parse the rules of an exclusion file; blank and comment lines are skipped.

    Raises:
        ConfigurationError: a line is not '<product glob> <path glob>'.
    """
    rules: list[ExclusionRule] = []
    for number, raw in enumerate(text.splitlines(), start=1):
        line = _COMMENT.sub("", raw).strip()
        if not line:
            continue
        # The path glob is everything after the product glob: Windows paths carry spaces
        # ("*\microsoft office\root\office16\*").
        fields = line.split(None, 1)
        if len(fields) != 2:
            raise ConfigurationError(
                f"exclude file {source}, line {number}: expected "
                f"'<product glob> <path glob>', got {raw.strip()!r}"
            )
        rules.append(ExclusionRule(fields[0].lower(), fields[1].lower(), number))
    return rules


@dataclass(frozen=True)
class ExcludedLine:
    """What the output needs to list one excluded product."""

    software: str
    score: int
    entry: ExcludedEntry


def excluded_lines(items: list[ExcludedLine], show_paths: bool) -> list[str]:
    """List the products the rules took out, with the rule(s) that played for each."""
    if not items:
        return []
    masked = sum(item.score for item in items)
    lines = [f"Excluded entries ({len(items)} products, score: {masked}):"]
    for item in items[:_TOP_EXCLUDED]:
        rules = "; ".join(str(rule) for rule in item.entry.distinct_rules())
        lines.append(f" - {item.software} - Score: {item.score} - rule: {rules}")
        if show_paths:
            lines.extend(
                f"   - {path} <- {rule}"
                for path, rule in sorted(item.entry.rules.items())
            )
    if len(items) > _TOP_EXCLUDED:
        lines.append(f" - .. (+{len(items) - _TOP_EXCLUDED} more)")
    return lines
