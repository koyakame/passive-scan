"""Deterministic trilingual remediation renderer (sandboxed Jinja2, zero LLM).

``render_localized_report`` joins the scan document with the rule dictionary: every
``FAIL`` / ``WARN`` check is matched to the dictionary entry whose
``business_impact`` fires it, localized for ``ja`` / ``en`` / ``zh-HK`` and rendered
inside the vendor email wrapper. Output is a pure function of the inputs - no
network, no clock, no model - so the same scan always renders the same packet.

Presentation follows the tier: T0 hides ``technical_spec`` / ``verification_step``
(the customer-facing free report), T1+ keeps them for the vendor email.
"""

from __future__ import annotations

import json
import logging
from functools import lru_cache
from typing import Any, Final, Mapping

from jinja2 import Undefined
from jinja2.sandbox import SandboxedEnvironment

from app.rendering.loader import load_rules, load_wrapper
from app.schemas.scan import (
    AssigneeRole,
    CheckResult,
    Locale,
    RenderedEmail,
    RenderedItem,
    RenderedReport,
    ScanResult,
    Tier,
)

logger = logging.getLogger(__name__)

#: ``CheckResult.status`` -> the ``business_impact`` that selects the rule entry.
FIRED_IMPACTS: Final[dict[str, str]] = {"FAIL": "fail", "WARN": "warn"}

#: Stable presentation order of the remediation owners.
ROLE_ORDER: Final[tuple[AssigneeRole, ...]] = ("dns_admin", "web_vendor", "internal_ops")

#: Rendered when a declared ``required_context_vars`` entry is absent from evidence.
MISSING_VALUE: Final[str] = "N/A"


class RenderingError(RuntimeError):
    """A dictionary template could not be rendered (a data bug, not a scan bug)."""


@lru_cache(maxsize=1)
def _environment() -> SandboxedEnvironment:
    """One sandboxed environment, shared by every template."""
    # ``Undefined`` (never ``StrictUndefined``): a variable the dictionary declares
    # but the evidence lacks must degrade to MISSING_VALUE, never raise.
    return SandboxedEnvironment(autoescape=False, undefined=Undefined)


def _render(template: Any, context: Mapping[str, Any]) -> str:
    try:
        return _environment().from_string(str(template)).render(**context).strip()
    except Exception as exc:  # pragma: no cover - guards a malformed dictionary
        raise RenderingError(str(exc)) from exc


def _localized(block: Mapping[str, Any], locale: Locale) -> str:
    value = block.get(locale) if isinstance(block, Mapping) else None
    if value is None:
        raise RenderingError(f"missing '{locale}' translation")
    return str(value)


def _normalize(value: Any) -> Any:
    """Keep Jinja context values printable: strings verbatim, containers as JSON."""
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return json.dumps(value, ensure_ascii=False, sort_keys=True)


def _context(result: ScanResult, check: CheckResult, entry: Mapping[str, Any]) -> dict[str, Any]:
    """Template context built from the evidence, with declared vars defaulted."""
    evidence = dict(check.evidence)
    context: dict[str, Any] = {
        "domain": result.domain,
        "evidence": _normalize(evidence.get("evidence", evidence)),
    }
    for key, value in evidence.items():
        if key == "evidence":
            continue
        if isinstance(value, (str, int, float, bool)) or value is None:
            context.setdefault(str(key), value)
    for name in entry.get("required_context_vars") or ():
        context.setdefault(str(name), MISSING_VALUE)
    return context


def _item(
    result: ScanResult,
    check: CheckResult,
    entry: Mapping[str, Any],
    wrapper: Mapping[str, Any],
    *,
    locale: Locale,
    hide_technical: bool,
) -> RenderedItem:
    """Render one remediation item from its dictionary entry."""
    instruction = entry.get("vendor_instruction", {}).get(locale) or {}
    context = _context(result, check, entry)
    impact = str(entry["business_impact"])
    return RenderedItem(
        check_id=check.id,
        rule_key=str(entry["rule_id"]),
        status=check.status,  # type: ignore[arg-type]
        status_label=_localized(wrapper["status_labels"][check.status], locale),
        title=_localized(entry["title"], locale),
        description=_localized(entry["description"], locale),
        business_impact=impact,  # type: ignore[arg-type]
        impact_explanation=_localized(wrapper["impact_explanations"][impact], locale),
        action_summary=_render(instruction.get("action_summary", ""), context),
        subject_tag=_render(instruction.get("subject_tag", ""), context),
        technical_spec=None
        if hide_technical
        else _render(instruction.get("technical_spec", ""), context),
        verification_step=None
        if hide_technical
        else _render(instruction.get("verification_step", ""), context),
        effort_minutes=int(entry["effort_minutes"]),
        assignee_role=check.assignee_role,
        role_label=_localized(wrapper["roles"][check.assignee_role]["label"], locale),
    )


def _email(
    result: ScanResult,
    group: list[RenderedItem],
    wrapper: Mapping[str, Any],
    *,
    locale: Locale,
    hide_technical: bool,
) -> RenderedEmail:
    """Render the wrapper for one remediation owner (one email per role)."""
    email = wrapper["email"]
    context = {
        "domain": result.domain,
        "role_label": group[0].role_label,
        "count": len(group),
        "total_effort_minutes": sum(item.effort_minutes for item in group),
        "prefix": _localized(email["subject_prefix"], locale),
    }
    item_templates = email.get("t0_item_template") if hide_technical else email.get("item_template")
    item_template = _localized(item_templates or email["item_template"], locale)
    item_blocks = [
        _render(item_template, {**context, **item.model_dump(mode="json"), "index": index})
        for index, item in enumerate(group, start=1)
    ]
    body = _render(
        _localized(email["body_template"], locale),
        {
            "introduction": _render(_localized(email["introduction"], locale), context),
            "items": "\n\n".join(item_blocks),
            "closing": _render(_localized(email["closing"], locale), context),
            "signature": _render(_localized(email["signature"], locale), context),
        },
    )
    return RenderedEmail(
        role=group[0].assignee_role,
        role_label=group[0].role_label,
        subject=_render(_localized(email["subject_template"], locale), context),
        body=body,
        item_count=len(group),
        total_effort_minutes=context["total_effort_minutes"],
    )


def render_localized_report(result: ScanResult, *, locale: Locale = "ja") -> RenderedReport:
    """Render the localized remediation packet for ``result`` (pure, deterministic)."""
    rules = load_rules()
    wrapper = load_wrapper()
    tier: Tier = result.tier
    hide_technical = tier == "T0"

    items: list[RenderedItem] = []
    for check in result.checks:
        impact = FIRED_IMPACTS.get(check.status)
        if impact is None:
            continue
        entry = rules.get(check.id, {}).get(impact)
        if entry is None:
            logger.warning("rule_missing check_id=%s impact=%s", check.id, impact)
            continue
        items.append(
            _item(result, check, entry, wrapper, locale=locale, hide_technical=hide_technical)
        )

    groups = ([item for item in items if item.assignee_role == role] for role in ROLE_ORDER)
    emails = [
        _email(result, group, wrapper, locale=locale, hide_technical=hide_technical)
        for group in groups
        if group
    ]

    cap_explanations = [
        _localized(wrapper["cap_explanations"][cap], locale)
        for cap in result.summary.applied_caps
        if cap in wrapper.get("cap_explanations", {})
    ]
    return RenderedReport(
        locale=locale,
        tier=tier,
        items=items,
        emails=emails,
        total_effort_minutes=sum(item.effort_minutes for item in items),
        applied_caps=list(result.summary.applied_caps),
        cap_explanations=cap_explanations,
    )


__all__ = [
    "FIRED_IMPACTS",
    "MISSING_VALUE",
    "ROLE_ORDER",
    "RenderingError",
    "render_localized_report",
]
