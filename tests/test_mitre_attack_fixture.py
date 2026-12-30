"""Integrity and offline-loading tests for the local MITRE ATT&CK fixture."""

import json
from pathlib import Path

from sigma.data import mitre_attack

TOOLS_DIR = Path(__file__).resolve().parent.parent / "tools"
FIXTURE = TOOLS_DIR / "mitre_attack_enterprise.json"


def test_mitre_attack_fixture_structure():
    data = json.loads(FIXTURE.read_text(encoding="utf-8"))
    assert data["type"] == "bundle"
    object_types = {obj["type"] for obj in data["objects"]}
    assert {"x-mitre-collection", "x-mitre-tactic", "attack-pattern"} <= object_types


def test_mitre_attack_fixture_loaded_offline(monkeypatch):
    def fail_urlopen(*args, **kwargs):
        raise AssertionError("network access used for MITRE ATT&CK data")

    monkeypatch.setattr(mitre_attack, "urlopen", fail_urlopen)
    mitre_attack.clear_cache()

    assert mitre_attack.mitre_attack_version == "20.1"
    mapping = mitre_attack.mitre_attack_techniques_tactics_mapping
    assert mapping["T1027.004"] == ["stealth"]
    assert mapping["T1027.005"] == ["stealth"]
    assert "stealth" in mitre_attack.mitre_attack_tactics.values()
