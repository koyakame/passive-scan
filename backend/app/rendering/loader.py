"""Read-only loader for the trilingual rule dictionary and vendor email wrapper.

The dictionary is pure data: one YAML entry per check (``business_impact`` is
``fail`` or ``warn``, which decides the status that fires it) plus one wrapper
holding the localized framing. Files are read once per process and cached, so
rendering is deterministic and never hits the network.
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Any, Final

import yaml

from app.core.config import resolve_shared_dir

#: Dictionary paths relative to the repository's ``shared/`` directory.
CHECKS_RELPATH: Final[str] = "rules_dict/checks"
WRAPPER_RELPATH: Final[str] = "rules_dict/templates/vendor_email_wrapper.yaml"

#: ``check_id`` -> ``business_impact`` -> entry.
RuleTable = dict[str, dict[str, dict[str, Any]]]

#: The only two values ``business_impact`` may take.
IMPACTS: Final[frozenset[str]] = frozenset({"fail", "warn"})


class RuleDictionaryError(RuntimeError):
    """The rule dictionary is missing, unreadable or malformed."""


def checks_dir() -> Path:
    """Absolute path of ``shared/rules_dict/checks`` (host and Docker layout)."""
    path = resolve_shared_dir() / CHECKS_RELPATH
    if not path.is_dir():
        raise RuleDictionaryError(f"rule dictionary not found at {path}")
    return path


def wrapper_path() -> Path:
    """Absolute path of ``shared/rules_dict/templates/vendor_email_wrapper.yaml``."""
    path = resolve_shared_dir() / WRAPPER_RELPATH
    if not path.is_file():
        raise RuleDictionaryError(f"vendor email wrapper not found at {path}")
    return path


def _read_yaml(path: Path) -> dict[str, Any]:
    document = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(document, dict):
        raise RuleDictionaryError(f"{path} is not a YAML mapping")
    return document


@lru_cache(maxsize=1)
def load_rules() -> RuleTable:
    """Load every ``rules_dict/checks/*/*.yaml`` entry, keyed by check and impact."""
    table: RuleTable = {}
    for path in sorted(checks_dir().glob("*/*.yaml")):
        entry = _read_yaml(path)
        check_id = str(entry.get("check_id") or path.stem)
        impact = str(entry.get("business_impact") or "")
        if impact not in IMPACTS:
            raise RuleDictionaryError(f"{path}: business_impact must be fail|warn")
        table.setdefault(check_id, {})[impact] = entry
    if not table:
        raise RuleDictionaryError("rule dictionary is empty")
    return table


@lru_cache(maxsize=1)
def load_wrapper() -> dict[str, Any]:
    """Load the localized vendor email wrapper (roles, labels, templates)."""
    wrapper = _read_yaml(wrapper_path())
    for section in ("roles", "status_labels", "impact_explanations", "email"):
        if section not in wrapper:
            raise RuleDictionaryError(f"vendor email wrapper is missing '{section}'")
    return wrapper


__all__ = [
    "CHECKS_RELPATH",
    "IMPACTS",
    "RuleDictionaryError",
    "RuleTable",
    "WRAPPER_RELPATH",
    "checks_dir",
    "load_rules",
    "load_wrapper",
    "wrapper_path",
]
