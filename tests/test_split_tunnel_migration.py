"""Regression tests for removing default geosite:category-porn and one-time migration."""

from __future__ import annotations

import json
from pathlib import Path

from core.registry import AppContext
from modules.split_tunnel import DEFAULT_SPLIT_DATA, SplitTunnelModule


def test_repo_has_no_default_porn_rule_or_srs() -> None:
    root = Path(__file__).resolve().parent.parent
    assert not (root / "data" / "rule_sets" / "geosite-category-porn.srs").exists()
    split_file = root / "data" / "split_tunnel.json"
    if split_file.exists():
        split_data = json.loads(split_file.read_text(encoding="utf-8"))
        assert split_data["websites"] == []
    assert DEFAULT_SPLIT_DATA["websites"] == []


def test_one_time_porn_migration_deletes_legacy_rule_and_srs_and_preserves_future_user_rule(tmp_path: Path) -> None:
    base_dir = tmp_path / "app"
    data_dir = tmp_path / "data"
    (base_dir / "rule_sets").mkdir(parents=True)
    (data_dir / "rule_sets").mkdir(parents=True)

    # Legacy bundled & cached .srs files (plus another neutral .srs)
    (base_dir / "rule_sets" / "geosite-category-porn.srs").write_bytes(b"SRS\x01porn")
    (base_dir / "rule_sets" / "geosite-youtube.srs").write_bytes(b"SRS\x01yt")
    (data_dir / "rule_sets" / "geosite-category-porn.srs").write_bytes(b"SRS\x01porn")

    # Legacy split_tunnel.json with auto-seeded id="35d2fd7f10" plus a user rule
    (data_dir / "split_tunnel.json").write_text(
        json.dumps(
            {
                "mode": "global",
                "apps": [],
                "websites": [
                    {
                        "id": "35d2fd7f10",
                        "value": "geosite:category-porn",
                        "match_type": "rule_set",
                        "action": "direct",
                        "enabled": True,
                    },
                    {
                        "id": "user123456",
                        "value": "youtube.com",
                        "match_type": "domain_suffix",
                        "action": "direct",
                        "enabled": True,
                    },
                ],
            }
        ),
        encoding="utf-8",
    )

    # AppContext skips seeding geosite-category-porn.srs while still seeding geosite-youtube.srs
    ctx = AppContext(base_dir, data_dir=data_dir)
    assert (data_dir / "rule_sets" / "geosite-youtube.srs").exists()

    mod = SplitTunnelModule(ctx, {"id": "split_tunnel"})
    cfg = mod.get_config()
    assert [w["id"] for w in cfg["websites"]] == ["user123456"]
    assert not (data_dir / "rule_sets" / "geosite-category-porn.srs").exists()
    assert not (base_dir / "rule_sets" / "geosite-category-porn.srs").exists()
    assert (data_dir / ".migrated_no_default_porn").exists()

    # Future user-added geosite:category-porn rule (new id) + .srs must be preserved on subsequent loads
    mod.add_website("geosite:category-porn", "rule_set", "direct")
    (data_dir / "rule_sets" / "geosite-category-porn.srs").write_bytes(b"SRS\x01user")

    mod2 = SplitTunnelModule(ctx, {"id": "split_tunnel"})
    cfg2 = mod2.get_config()
    assert any(w["value"] == "geosite:category-porn" for w in cfg2["websites"])
    assert (data_dir / "rule_sets" / "geosite-category-porn.srs").exists()
