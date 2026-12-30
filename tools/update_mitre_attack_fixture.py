#!/usr/bin/env python3
"""Refresh the trimmed MITRE ATT&CK Enterprise STIX fixture used by the tests.

Downloads the MITRE ATT&CK Enterprise STIX collection and keeps only the
objects consumed by the test suite: the ``x-mitre-collection`` object, the
``x-mitre-tactic`` objects and the ``attack-pattern`` objects for the listed
techniques, reduced to the fields read by ``sigma.data.mitre_attack``.
"""

import argparse
import json
from pathlib import Path
from urllib.request import urlopen

URL = (
    "https://github.com/mitre-attack/attack-stix-data/raw/refs/heads/master/"
    "enterprise-attack/enterprise-attack.json"
)
TECHNIQUES = ("T1027.004", "T1027.005")
OUTPUT = Path(__file__).resolve().parent / "mitre_attack_enterprise.json"


def external_ids(obj: dict) -> set:
    return {
        ref.get("external_id")
        for ref in obj.get("external_references", [])
        if ref.get("source_name") == "mitre-attack"
    }


def trim(data: dict, techniques) -> dict:
    wanted = set(techniques)
    objects = []
    for obj in data.get("objects", []):
        obj_type = obj.get("type")
        if obj_type == "x-mitre-collection":
            objects.append(
                {
                    "type": obj_type,
                    "name": obj.get("name"),
                    "x_mitre_version": obj.get("x_mitre_version"),
                }
            )
        elif obj_type == "x-mitre-tactic":
            objects.append(
                {
                    "type": obj_type,
                    "name": obj.get("name"),
                    "x_mitre_shortname": obj.get("x_mitre_shortname"),
                    "external_references": obj.get("external_references", []),
                }
            )
        elif obj_type == "attack-pattern" and external_ids(obj) & wanted:
            objects.append(
                {
                    "type": obj_type,
                    "name": obj.get("name"),
                    "external_references": obj.get("external_references", []),
                    "kill_chain_phases": obj.get("kill_chain_phases", []),
                }
            )
    return {"type": "bundle", "id": data["id"], "objects": objects}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--url",
        default=URL,
        help="MITRE ATT&CK Enterprise STIX collection URL or local file path",
    )
    parser.add_argument("--techniques", nargs="*", default=list(TECHNIQUES))
    parser.add_argument("--output", type=Path, default=OUTPUT)
    args = parser.parse_args()

    if args.url.startswith(("http://", "https://")):
        with urlopen(args.url, timeout=60) as response:  # noqa: S310
            data = json.load(response)
    else:
        data = json.loads(Path(args.url).read_text(encoding="utf-8"))

    trimmed = trim(data, args.techniques)
    args.output.write_text(
        json.dumps(trimmed, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    print(f"Wrote {len(trimmed['objects'])} objects to {args.output}")


if __name__ == "__main__":
    main()
