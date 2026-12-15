"""Base contract for every removable/toggleable ModBox VPN feature module."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from core.registry import AppContext


class BaseModule:
    """Every feature module subclasses BaseModule and implements only the hooks it needs.

    To remove a feature from ModBox VPN:
      1. Set "enabled": false in features.json (or remove its entry in Settings -> Modules), OR
      2. Delete its file in modules/ and remove its entry from features.json.
    """

    module_id: str = ""
    display_name: str = ""

    def __init__(self, ctx: "AppContext", manifest_entry: dict[str, Any]):
        self.ctx = ctx
        self.manifest = manifest_entry
        self.module_id = manifest_entry.get("id", self.module_id)
        self.display_name = manifest_entry.get("name", self.display_name)

    def on_start(self) -> None:
        """Called once when the application boots."""

    def contribute_config(self, config_inputs: dict[str, Any]) -> None:
        """Optionally enrich config_inputs before building sing-box JSON."""

    def on_before_connect(self, profile: dict[str, Any], runtime: dict[str, Any]) -> None:
        """Called right before sing-box starts (e.g. start local limiter relays)."""

    def on_connected(self, profile: dict[str, Any], runtime: dict[str, Any]) -> None:
        """Called once sing-box is up and Clash API is reachable."""

    def on_disconnected(self) -> None:
        """Called after sing-box stops."""

    def on_shutdown(self) -> None:
        """Called on app exit (clean up threads, sockets, WFP filters, tray)."""

    def get_status(self) -> dict[str, Any]:
        """Return lightweight module status for the dashboard/UI."""
        return {"enabled": True}

    def get_api(self) -> dict[str, Any]:
        """Return {method_name: callable} exposed to the WebView2 JS frontend."""
        return {}
