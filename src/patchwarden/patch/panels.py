"""The real adapter for each access method."""

from __future__ import annotations

from ..models import AccessMethod
from .adapters import AgentAdapter, HostingAdapter
from .cpanel import CpanelAdapter
from .plesk import PleskAdapter

REAL_ADAPTERS: dict[AccessMethod, type[HostingAdapter]] = {
    AccessMethod.cpanel: CpanelAdapter,
    AccessMethod.plesk: PleskAdapter,
    AccessMethod.plugin: AgentAdapter,
}
