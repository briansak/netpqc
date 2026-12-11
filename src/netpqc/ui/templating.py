"""Jinja2 environment for the dashboard and the HTML report.

Autoescaping is on for every template: hostnames, banners, certificate
subjects and evidence come from the devices and are never trusted as markup.
"""

from __future__ import annotations

import base64
from functools import cache
from importlib import resources
from typing import Any

from jinja2 import Environment, PackageLoader, StrictUndefined

from netpqc import __version__
from netpqc.ui.icons import icon, icon_sprite


@cache
def environment() -> Environment:
    env = Environment(
        loader=PackageLoader("netpqc.ui", "templates"),
        autoescape=True,
        undefined=StrictUndefined,
        trim_blocks=True,
        lstrip_blocks=True,
    )
    env.globals.update(icon=icon, icon_sprite=icon_sprite, version=__version__)
    return env


def render(template: str, **context: Any) -> str:
    return environment().get_template(template).render(**context)


@cache
def static_bytes(name: str) -> bytes:
    """A file from netpqc/ui/static, as served by the dashboard."""
    return resources.files("netpqc.ui").joinpath("static", name).read_bytes()


def static_asset(name: str) -> str:
    """A text file from netpqc/ui/static (inlined in the standalone report)."""
    return static_bytes(name).decode("utf-8")


def static_data_uri(name: str, media_type: str) -> str:
    """A binary static file as a data: URI, for the offline report's img-src data: only."""
    return f"data:{media_type};base64,{base64.b64encode(static_bytes(name)).decode('ascii')}"
