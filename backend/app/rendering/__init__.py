"""Deterministic, zero-LLM rendering of the remediation packets.

``loader`` reads the trilingual rule dictionary from ``shared/rules_dict`` once per
process; ``renderer`` turns a :class:`~app.schemas.scan.ScanResult` into a
localized :class:`~app.schemas.scan.RenderedReport` with a sandboxed Jinja2
environment. Nothing here touches the network, a model or a clock.
"""

from app.rendering.loader import load_rules, load_wrapper
from app.rendering.renderer import render_localized_report

__all__ = ["load_rules", "load_wrapper", "render_localized_report"]
