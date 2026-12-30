#!/usr/bin/env python3
"""Validate the VPNOpenWRT planning/settings package.

Usage (from any directory):
    py -3 settings/tools/validate_package.py

The validator uses only the Python standard library.  It checks JSON syntax,
cross-references between defaults, catalog, profiles and export example,
enforces the "no secrets in rules" rule, and executes the reference rule
engine against the check-address and conflict cases.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any, Dict, List

HERE = Path(__file__).resolve().parent
SETTINGS = HERE.parent
sys.path.insert(0, str(HERE))

import rule_engine as eng  # noqa: E402

FORBIDDEN_KEYS = {
    "password", "passwd", "privatekey", "private_key", "private-key",
    "presharedkey", "preshared_key", "preshared-key", "secret", "apikey",
    "api_key", "token", "uuid", "auth", "credentials", "subscriptionurl",
    "subscription_url", "publickey", "public_key", "shortid", "short_id",
}
URI_RE = re.compile(r"\b(?:vless|vmess|ss|trojan|wireguard|amneziawg|hysteria2?|tuic|socks|http|https)://", re.IGNORECASE)


class ValidationFailure(Exception):
    pass


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValidationFailure(message)


def load_json(rel: str) -> Any:
    path = SETTINGS / rel
    require(path.is_file(), f"missing file: {rel}")
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValidationFailure(f"invalid JSON in {rel}: {exc}") from exc


def scan_no_secrets(value: Any, where: str, found: List[str]) -> None:
    if isinstance(value, dict):
        for key, child in value.items():
            if key.lower() in FORBIDDEN_KEYS:
                found.append(f"{where}.{key}: forbidden secret-like field")
            scan_no_secrets(child, f"{where}.{key}", found)
    elif isinstance(value, list):
        for i, child in enumerate(value):
            scan_no_secrets(child, f"{where}[{i}]", found)
    elif isinstance(value, str):
        if URI_RE.search(value):
            found.append(f"{where}: share/config URL scheme is not allowed in rules ({value[:48]!r})")


def main() -> int:
    checks = 0
    try:
        # 1. Every JSON file in the package must parse.
        json_files = sorted(SETTINGS.rglob("*.json"))
        require(len(json_files) >= 10, "settings package looks incomplete")
        for path in json_files:
            try:
                json.loads(path.read_text(encoding="utf-8"))
            except json.JSONDecodeError as exc:
                raise ValidationFailure(f"invalid JSON in {path.relative_to(SETTINGS)}: {exc}") from exc
            checks += 1
        print(f"[ok] parsed {len(json_files)} JSON files")

        # 2. App, network and service defaults: basic semantics from the TZ.
        app = load_json("app.defaults.json")
        require(app["schema"] == "vpnopenwrt/app-settings@1", "app.defaults schema")
        require(app["startup"]["launchAtLogin"] is False, "launchAtLogin must default to false")
        require(app["interface"]["minimizeToTray"] is True, "minimizeToTray must default to true")
        require(app["interface"]["tray"]["menu"][0]["id"] == "open", "tray menu[0]")
        require(app["interface"]["tray"]["menu"][1]["id"] == "toggle_routing", "tray menu[1]")
        require(app["interface"]["tray"]["menu"][2]["id"] == "exit", "tray menu[2]")
        require(app["routing"]["unmatchedTarget"] == "direct", "unmatched traffic must be direct")
        require(app["routing"]["failClosedPerConnection"] is True, "per-connection fail-closed must be on")
        checks += 1

        net = load_json("network.defaults.json")
        require(net["schema"] == "vpnopenwrt/network-defaults@1", "network.defaults schema")
        require(net["engine"]["kind"] == "sing-box" and net["engine"]["mode"] == "tun", "sing-box TUN required")
        require(net["tun"]["autoRoute"] is True and net["tun"]["strictRoute"] is True, "TUN auto/strict route")
        require(net["dns"]["matchedRule"] == "resolver-detoured-through-rule-target", "per-rule DNS detour")
        require(net["dns"]["unmatched"] == "direct", "unmatched DNS must be direct")
        require(net["ipv6"]["mode"] in net["ipv6"]["allowedModes"], "IPv6 default mode")
        require(net["failClosed"]["enabled"] is True, "fail-closed must be enabled by default")
        require(net["failClosed"]["guard"]["independentOfUiProcess"] is True, "guard independent of UI")
        require(net["failClosed"]["guard"]["independentOfCoreProcess"] is True, "guard independent of core")
        checks += 1

        svc = load_json("service.defaults.json")
        require(svc["schema"] == "vpnopenwrt/windows-service@1", "service.defaults schema")
        require(svc["processModel"]["uiElevated"] is False, "UI must not run elevated")
        require(svc["service"]["account"] == "LocalSystem", "core service account")
        require(svc["service"]["startType"] == "delayed-auto", "service start type")
        require(len(svc["service"]["failureActions"]) >= 2, "service recovery actions")
        require(svc["ipc"]["transport"] == "Windows named pipe", "IPC transport")
        require(svc["ipc"]["pipePrefix"].startswith("\\\\.\\pipe\\"), "pipe prefix")
        require(svc["secrets"]["protection"].startswith("Windows DPAPI"), "Windows DPAPI secrets")
        require(svc["state"]["containsSecrets"] is False, "session state has no secrets")
        checks += 1
        print("[ok] defaults: startup/tray, TUN/DNS/IPv6/fail-closed, service/DPAPI")

        # 3. Catalog and fixture lists.
        catalog = load_json("routing/lists.catalog.json")
        require(catalog["schema"] == "vpnopenwrt/list-catalog@1", "catalog schema")
        list_ids = set()
        for entry in catalog["lists"]:
            lid = entry["id"]
            require(isinstance(lid, str) and lid not in list_ids, f"duplicate/invalid catalog list {lid!r}")
            require(set(entry["names"]) >= {"ru", "en"}, f"catalog {lid}: ru/en names")
            require(isinstance(entry.get("source"), dict), f"catalog {lid}: source")
            list_ids.add(lid)
        require(len(list_ids) >= 20, "catalog should contain the main ready lists")
        fixture = eng.normalize_fixture(load_json("routing/test/fixture-lists.json"))
        unknown_fixture = set(fixture) - list_ids
        require(not unknown_fixture, f"fixture lists absent from catalog: {sorted(unknown_fixture)}")
        checks += 1
        print(f"[ok] list catalog: {len(list_ids)} lists; fixture: {len(fixture)} lists")

        # 4. Profiles and routing defaults.
        norm_profiles: Dict[str, Dict[str, Any]] = {}
        for rel in sorted((SETTINGS / "routing" / "profiles").glob("*.json")):
            raw = json.loads(rel.read_text(encoding="utf-8"))
            rel_key = rel.relative_to(SETTINGS / "routing").as_posix()
            found: List[str] = []
            scan_no_secrets(raw, rel_key, found)
            require(not found, "; ".join(found))
            norm_profiles[rel_key] = eng.validate_profile(raw, known_lists=list_ids)
        require(len(norm_profiles) >= 3, "expected at least three example profiles")

        rd = load_json("routing/routing.defaults.json")
        require(rd["schema"] == "vpnopenwrt/routing-defaults@1", "routing.defaults schema")
        default_profiles = [eng.validate_profile(p, known_lists=list_ids) for p in rd["profiles"]]
        require(any(p["id"] == rd["activeProfile"] for p in default_profiles), "activeProfile missing")
        require(all(not p["rules"] for p in default_profiles), "default profile must start with no rules")
        checks += 1
        print(f"[ok] routing defaults and {len(norm_profiles)} example profiles")

        # 5. Export example: schema, no secrets, rules validate.
        export = load_json("routing/export/rules-export.example.json")
        require(export["schema"] == eng.EXPORT_SCHEMA, "export schema")
        require(export["containsSecrets"] is False, "containsSecrets must be false")
        found = []
        scan_no_secrets(export, "rules-export.example.json", found)
        require(not found, "; ".join(found))
        wrapped = {
            "schema": eng.PROFILE_SCHEMA,
            "id": "export-example",
            "name": export["profileName"],
            "enabled": True,
            "defaultTarget": export["defaultTarget"],
            "connectionSlots": export["connectionSlots"],
            "rules": export["rules"],
        }
        export_norm = eng.validate_profile(wrapped, known_lists=list_ids)
        require(len(export_norm["rules"]) >= 1, "export has no rules")
        checks += 1
        print("[ok] rules export example: valid, containsSecrets=false, no credential fields or URLs")

        # 6. Check-address cases: reference engine and compiled tiers must agree.
        cases_doc = load_json("routing/test/check-address.cases.json")
        require(cases_doc["schema"] == "vpnopenwrt/check-address-cases@1", "cases schema")
        for n, case in enumerate(cases_doc["cases"], 1):
            rel = case["profile"]
            require(rel in norm_profiles, f"case #{n}: unknown profile {rel}")
            profile = norm_profiles[rel]
            expected = case["expect"]
            resolved_ip = case.get("resolvedIp")
            got = eng.check_address(profile, case["input"], fixture, resolved_ip=resolved_ip)
            for field in ("stage", "ruleId", "target"):
                require(got[field] == expected[field],
                        f"case #{n} {rel} {case['input']!r}: {field} expected {expected[field]!r}, got {got[field]!r}")
            if resolved_ip is None:
                compiled = eng.compile_route(profile, fixture)
                lookup = eng.lookup_compiled(compiled, case["input"])
                require(lookup["stage"] == expected["stage"] and lookup["target"] == expected["target"],
                        f"case #{n} {rel} {case['input']!r}: compiled route disagrees: {lookup!r} != {expected!r}")
            checks += 1
        print(f"[ok] check-address cases: {len(cases_doc['cases'])} passed (reference engine + compiled tiers)")

        # 7. Conflict cases.
        for n, case in enumerate(cases_doc["conflictCases"], 1):
            rel = case["profile"]
            require(rel in norm_profiles, f"conflict case #{n}: unknown profile {rel}")
            actual = eng.find_conflicts(norm_profiles[rel], fixture)
            actual_pairs = {(c["ruleAId"], c["ruleBId"], c["kind"]): c for c in actual}
            expected_pairs = {(p["ruleAId"], p["ruleBId"], p["kind"]): p for p in case["expectPairs"]}
            require(set(actual_pairs) == set(expected_pairs),
                    f"conflict case #{n} {rel}: pairs expected {sorted(expected_pairs)}, got {sorted(actual_pairs)}")
            for key, expected in expected_pairs.items():
                entry = actual_pairs[key]
                example = next((e for e in entry["examples"] if e["address"] == expected["sampleAddress"]), None)
                require(example is not None,
                        f"conflict {key}: sample {expected['sampleAddress']!r} not in {entry['examples']!r}")
                require(example["winnerRuleId"] == expected["winnerRuleId"],
                        f"conflict {key}: winner expected {expected['winnerRuleId']!r}, got {example['winnerRuleId']!r}")
                require(entry["overlapCount"] >= 1, f"conflict {key}: non-positive overlapCount")
            checks += 1
        print(f"[ok] conflict cases: {len(cases_doc['conflictCases'])} profiles passed")

        print(f"OK: package is consistent ({checks} checks/groups executed).")
        return 0
    except ValidationFailure as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1
    except eng.RuleModelError as exc:
        print(f"FAIL: rule model error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
