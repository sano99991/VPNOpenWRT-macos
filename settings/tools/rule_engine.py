#!/usr/bin/env python3
"""Rule semantics for the VPNOpenWRT settings package.

This module is a small, dependency-free reference implementation of the rule
policy described in docs/RULES-DNS-AND-IPV6.md.  It is intentionally not the
production engine: the application compiles the same model into sing-box route
and DNS rules.  The reference engine exists so that the settings package can be
validated and so that examples of precedence, conflicts and "check address" are
executable.

Policy summary (version 1):
  * Rules are listed top-to-bottom. A lower index means a higher rule.
  * Plain domains match the host and all subdomains (suffix semantics).
  * Ready lists are materialised by the release build into suffix/exact
    patterns and belong to the rule that references them.
  * Domain matches are evaluated before IP matches.
  * Among matching domain patterns, more labels win; at equal label count an
    exact pattern wins over a suffix; remaining ties go to the higher rule.
  * Among matching IP networks, the longest prefix wins; ties go to the higher
    rule.
  * A matched rule never falls through to the next rule or to final/direct.
    A disabled or unavailable target is an explicit reject in the production
    compiler; this module only resolves the target selected by the rules.
  * Unmatched input goes to defaultTarget (direct in the product).
"""

from __future__ import annotations

import ipaddress
import json
import re
from typing import Any, Dict, Iterable, List, Optional, Tuple
from urllib.parse import urlsplit

PROFILE_SCHEMA = "vpnopenwrt/routing-profile@1"
EXPORT_SCHEMA = "vpnopenwrt/rules-export@1"
SCHEMA_VERSION = 1

_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_TARGET_KINDS = ("connection", "direct", "block")


class RuleModelError(ValueError):
    """Raised when a profile, rule or address is malformed."""


# ---------------------------------------------------------------------------
# Normalisation and validation
# ---------------------------------------------------------------------------


def normalize_domain(raw: str) -> str:
    """Return an ACE/lower-case host name; reject URLs, IPs and single labels."""
    if not isinstance(raw, str):
        raise RuleModelError(f"domain must be a string: {raw!r}")
    value = raw.strip().lower()
    if not value:
        raise RuleModelError("domain is empty")
    if value.startswith("*."):
        # A leading wildcard is accepted as a courtesy and means the same as a
        # plain domain in this policy (host and all subdomains).
        value = value[2:]
    if value.endswith("."):
        value = value[:-1]
    if not value:
        raise RuleModelError(f"invalid domain: {raw!r}")
    if any(ch in value for ch in "/:?#@[] \t\r\n"):
        raise RuleModelError(f"domain must not contain URL parts, port or spaces: {raw!r}")
    try:
        ascii_name = value.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise RuleModelError(f"invalid internationalised domain {raw!r}: {exc}") from exc
    if len(ascii_name) > 253:
        raise RuleModelError(f"domain is too long: {raw!r}")
    labels = ascii_name.split(".")
    if len(labels) < 2:
        raise RuleModelError(f"single-label domains are not allowed: {raw!r}")
    for label in labels:
        if not _LABEL_RE.match(label):
            raise RuleModelError(f"invalid label {label!r} in domain {raw!r}")
    if labels[-1].isdigit():
        # Rejects IPv4 literals and malformed dotted quads such as 1.2.3.999.
        raise RuleModelError(f"IP literals and numeric TLDs are not domains: {raw!r}")
    return ascii_name


def normalize_connection_ref(raw: str) -> str:
    if not isinstance(raw, str) or not _ID_RE.match(raw):
        raise RuleModelError(f"invalid connection ref: {raw!r}")
    return raw


def validate_target(target: Any, *, where: str) -> Dict[str, Any]:
    if not isinstance(target, dict):
        raise RuleModelError(f"{where}: target must be an object")
    kind = target.get("kind")
    if kind not in _TARGET_KINDS:
        raise RuleModelError(f"{where}: target.kind must be one of {_TARGET_KINDS}")
    if kind == "connection":
        ref = target.get("connectionRef")
        if not isinstance(ref, str):
            raise RuleModelError(f"{where}: connection target needs connectionRef")
        return {"kind": "connection", "connectionRef": normalize_connection_ref(ref)}
    extra = set(target) - {"kind"}
    if extra:
        raise RuleModelError(f"{where}: unexpected target keys: {sorted(extra)}")
    return {"kind": kind}


def canonical_target(target: Dict[str, Any]) -> Dict[str, Any]:
    return json.loads(json.dumps(target, sort_keys=True))


def _check_localized_name(value: Any, *, where: str, required: bool = True) -> None:
    if value is None and not required:
        return
    if not isinstance(value, dict):
        raise RuleModelError(f"{where}: name must be an object with ru/en")
    for lang in ("ru", "en"):
        text = value.get(lang)
        if not isinstance(text, str) or not text.strip():
            raise RuleModelError(f"{where}: name.{lang} must be a non-empty string")


def _normalize_lists_field(value: Any, *, where: str) -> List[str]:
    if not isinstance(value, list):
        raise RuleModelError(f"{where}: must be an array")
    result: List[str] = []
    for item in value:
        if not isinstance(item, str) or not _ID_RE.match(item):
            raise RuleModelError(f"{where}: invalid list id {item!r}")
        if item not in result:
            result.append(item)
    return result


def normalize_addresses(addresses: Any, *, where: str, known_lists: Optional[set] = None) -> Dict[str, List[str]]:
    if not isinstance(addresses, dict):
        raise RuleModelError(f"{where}: addresses must be an object")
    unknown = set(addresses) - {"domains", "readyLists", "ipCidrs"}
    if unknown:
        raise RuleModelError(f"{where}: unexpected addresses keys: {sorted(unknown)}")
    domains_raw = addresses.get("domains", [])
    lists_raw = addresses.get("readyLists", [])
    cidrs_raw = addresses.get("ipCidrs", [])
    if not isinstance(domains_raw, list):
        raise RuleModelError(f"{where}: addresses.domains must be an array")
    if not isinstance(cidrs_raw, list):
        raise RuleModelError(f"{where}: addresses.ipCidrs must be an array")
    domains: List[str] = []
    for raw in domains_raw:
        try:
            dom = normalize_domain(raw)
        except RuleModelError as exc:
            raise RuleModelError(f"{where}: {exc}") from exc
        if dom not in domains:
            domains.append(dom)
    ready_lists = _normalize_lists_field(lists_raw, where=f"{where}.addresses.readyLists")
    if known_lists is not None:
        for list_id in ready_lists:
            if list_id not in known_lists:
                raise RuleModelError(f"{where}: unknown ready list {list_id!r}")
    cidrs: List[str] = []
    for raw in cidrs_raw:
        if not isinstance(raw, str) or not raw.strip():
            raise RuleModelError(f"{where}: invalid CIDR {raw!r}")
        try:
            net = ipaddress.ip_network(raw.strip(), strict=False)
        except ValueError as exc:
            raise RuleModelError(f"{where}: invalid IP/CIDR {raw!r}: {exc}") from exc
        canonical = str(net)
        if canonical not in cidrs:
            cidrs.append(canonical)
    return {"domains": domains, "readyLists": ready_lists, "ipCidrs": cidrs}


def normalize_slot(slot: Any, *, where: str) -> Dict[str, Any]:
    if not isinstance(slot, dict):
        raise RuleModelError(f"{where}: connection slot must be an object")
    unknown = set(slot) - {"ref", "label", "suggestedType", "hint", "note"}
    if unknown:
        raise RuleModelError(f"{where}: unexpected slot keys: {sorted(unknown)}")
    ref = slot.get("ref")
    if not isinstance(ref, str):
        raise RuleModelError(f"{where}: slot ref is missing")
    ref = normalize_connection_ref(ref)
    out: Dict[str, Any] = {"ref": ref}
    if "label" in slot:
        _check_localized_name(slot["label"], where=f"{where}.label")
        out["label"] = {"ru": slot["label"]["ru"], "en": slot["label"]["en"]}
    hint = slot.get("suggestedType", slot.get("hint"))
    if hint is not None:
        if not isinstance(hint, str) or not _ID_RE.match(hint):
            raise RuleModelError(f"{where}: invalid suggestedType {hint!r}")
        out["suggestedType"] = hint
    if "note" in slot:
        if not isinstance(slot["note"], str):
            raise RuleModelError(f"{where}: note must be a string")
        out["note"] = slot["note"]
    return out


def validate_profile(profile: Any, *, known_lists: Optional[set] = None) -> Dict[str, Any]:
    """Validate a routing-profile object and return a normalised copy."""
    if not isinstance(profile, dict):
        raise RuleModelError("profile must be an object")
    if profile.get("schema") != PROFILE_SCHEMA:
        raise RuleModelError(f"schema must be {PROFILE_SCHEMA!r}")
    allowed_top = {"schema", "id", "name", "description", "enabled", "defaultTarget", "connectionSlots", "rules"}
    extra = set(profile) - allowed_top
    if extra:
        raise RuleModelError(f"unexpected profile keys: {sorted(extra)}")
    pid = profile.get("id")
    if not isinstance(pid, str) or not _ID_RE.match(pid):
        raise RuleModelError(f"invalid profile id {pid!r}")
    _check_localized_name(profile.get("name"), where="profile.name")
    if "description" in profile:
        _check_localized_name(profile["description"], where="profile.description", required=True)
    enabled = profile.get("enabled", True)
    if not isinstance(enabled, bool):
        raise RuleModelError("profile.enabled must be a boolean")
    default_target = validate_target(profile.get("defaultTarget"), where="profile.defaultTarget")

    slots_raw = profile.get("connectionSlots", [])
    if not isinstance(slots_raw, list):
        raise RuleModelError("connectionSlots must be an array")
    slots: List[Dict[str, Any]] = []
    slot_refs = set()
    for i, raw in enumerate(slots_raw):
        slot = normalize_slot(raw, where=f"connectionSlots[{i}]")
        if slot["ref"] in slot_refs:
            raise RuleModelError(f"duplicate connection slot {slot['ref']!r}")
        slot_refs.add(slot["ref"])
        slots.append(slot)

    rules_raw = profile.get("rules", [])
    if not isinstance(rules_raw, list):
        raise RuleModelError("rules must be an array")
    rules: List[Dict[str, Any]] = []
    rule_ids = set()
    for i, raw in enumerate(rules_raw):
        where = f"rules[{i}]"
        if not isinstance(raw, dict):
            raise RuleModelError(f"{where}: rule must be an object")
        extra = set(raw) - {"id", "name", "enabled", "target", "addresses"}
        if extra:
            raise RuleModelError(f"{where}: unexpected rule keys: {sorted(extra)}")
        rid = raw.get("id")
        if not isinstance(rid, str) or not _ID_RE.match(rid):
            raise RuleModelError(f"{where}: invalid rule id {rid!r}")
        if rid in rule_ids:
            raise RuleModelError(f"{where}: duplicate rule id {rid!r}")
        rule_ids.add(rid)
        _check_localized_name(raw.get("name"), where=f"{where}.name")
        rule_enabled = raw.get("enabled")
        if not isinstance(rule_enabled, bool):
            raise RuleModelError(f"{where}: enabled must be a boolean")
        target = validate_target(raw.get("target"), where=where)
        if target["kind"] == "connection" and target["connectionRef"] not in slot_refs:
            raise RuleModelError(f"{where}: connectionRef {target['connectionRef']!r} is not declared in connectionSlots")
        addresses = normalize_addresses(raw.get("addresses"), where=where, known_lists=known_lists)
        if rule_enabled and not (addresses["domains"] or addresses["readyLists"] or addresses["ipCidrs"]):
            raise RuleModelError(f"{where}: enabled rule has no addresses")
        rules.append({
            "id": rid,
            "name": {"ru": raw["name"]["ru"], "en": raw["name"]["en"]},
            "enabled": rule_enabled,
            "target": target,
            "addresses": addresses,
        })
    return {
        "schema": PROFILE_SCHEMA,
        "id": pid,
        "name": {"ru": profile["name"]["ru"], "en": profile["name"]["en"]},
        **({"description": {"ru": profile["description"]["ru"], "en": profile["description"]["en"]}} if "description" in profile else {}),
        "enabled": enabled,
        "defaultTarget": default_target,
        "connectionSlots": slots,
        "rules": rules,
    }


def normalize_fixture(fixture: Any) -> Dict[str, List[str]]:
    if not isinstance(fixture, dict) or "lists" not in fixture:
        raise RuleModelError("fixture must have a 'lists' object")
    lists = fixture["lists"]
    if not isinstance(lists, dict):
        raise RuleModelError("fixture.lists must be an object")
    out: Dict[str, List[str]] = {}
    for list_id, entries in lists.items():
        if not isinstance(list_id, str) or not _ID_RE.match(list_id):
            raise RuleModelError(f"invalid fixture list id {list_id!r}")
        if not isinstance(entries, list):
            raise RuleModelError(f"fixture list {list_id!r} must be an array")
        normalized: List[str] = []
        for entry in entries:
            if not isinstance(entry, str):
                raise RuleModelError(f"fixture list {list_id!r}: entries must be strings")
            exact = entry.startswith("=")
            raw = entry[1:] if exact else entry
            value = ("=" if exact else "") + normalize_domain(raw)
            if value not in normalized:
                normalized.append(value)
        out[list_id] = normalized
    return out


# ---------------------------------------------------------------------------
# Pattern compilation
# ---------------------------------------------------------------------------


def _list_patterns(fixture_lists: Dict[str, List[str]], list_id: str) -> Iterable[Tuple[str, bool]]:
    if list_id not in fixture_lists:
        raise RuleModelError(f"no materialised patterns for ready list {list_id!r}")
    for entry in fixture_lists[list_id]:
        if entry.startswith("="):
            yield entry[1:], True
        else:
            yield entry, False


def _pattern_records(profile: Dict[str, Any], fixture_lists: Dict[str, List[str]]) -> List[Dict[str, Any]]:
    """Flatten enabled rules into domain/IP pattern records."""
    records: List[Dict[str, Any]] = []
    for index, rule in enumerate(profile["rules"]):
        if not rule["enabled"]:
            continue
        target = canonical_target(rule["target"])
        base = {"ruleIndex": index, "ruleId": rule["id"], "target": target}
        for domain in rule["addresses"]["domains"]:
            records.append({**base, "kind": "domain", "domain": domain, "exact": False,
                            "labels": domain.count(".") + 1, "source": "explicit"})
        for list_id in rule["addresses"]["readyLists"]:
            for domain, exact in _list_patterns(fixture_lists, list_id):
                records.append({**base, "kind": "domain", "domain": domain, "exact": exact,
                                "labels": domain.count(".") + 1, "source": f"list:{list_id}", "listId": list_id})
        for cidr in rule["addresses"]["ipCidrs"]:
            net = ipaddress.ip_network(cidr)
            records.append({**base, "kind": "ip", "network": net, "cidr": str(net),
                            "version": net.version, "prefixlen": net.prefixlen, "source": "explicit"})
    return records


def _domain_matches(pattern: Dict[str, Any], host: str) -> bool:
    domain = pattern["domain"]
    if pattern["exact"]:
        return host == domain
    return host == domain or host.endswith("." + domain)


def _domain_sort_key(pattern: Dict[str, Any]) -> Tuple[int, int, int]:
    # More labels first, exact before suffix, then the higher rule (lower index).
    return pattern["labels"], int(pattern["exact"]), -pattern["ruleIndex"]


def _ip_sort_key(pattern: Dict[str, Any]) -> Tuple[int, int]:
    # Longest prefix first, then the higher rule. IPv4 and IPv6 never overlap.
    return pattern["prefixlen"], -pattern["ruleIndex"]


def _winner_domain(domain_patterns: List[Dict[str, Any]], host: str) -> Optional[Dict[str, Any]]:
    matches = [p for p in domain_patterns if _domain_matches(p, host)]
    return max(matches, key=_domain_sort_key) if matches else None


def _winner_ip(ip_patterns: List[Dict[str, Any]], ip: ipaddress._BaseAddress) -> Optional[Dict[str, Any]]:
    matches = [p for p in ip_patterns if p["version"] == ip.version and ip in p["network"]]
    return max(matches, key=_ip_sort_key) if matches else None


def parse_address_input(value: str) -> Tuple[str, Any]:
    """Parse URL/host:port/host into ('domain', host) or ('ip', ip_address)."""
    if not isinstance(value, str) or not value.strip():
        raise RuleModelError("address is empty")
    text = value.strip()
    try:
        return "ip", ipaddress.ip_address(text)
    except ValueError:
        pass
    candidate = text
    if "://" in candidate:
        parsed = urlsplit(candidate)
        if not parsed.hostname:
            raise RuleModelError(f"URL has no host: {value!r}")
        candidate = parsed.hostname
    else:
        candidate = candidate.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
        if candidate.startswith("["):
            end = candidate.find("]")
            if end < 0:
                raise RuleModelError(f"invalid bracketed address: {value!r}")
            candidate = candidate[1:end]
        elif candidate.count(":") == 1:
            candidate = candidate.rsplit(":", 1)[0]
    try:
        return "ip", ipaddress.ip_address(candidate)
    except ValueError:
        pass
    return "domain", normalize_domain(candidate)


def check_address(profile: Dict[str, Any], value: str, fixture_lists: Dict[str, List[str]],
                  *, resolved_ip: Optional[str] = None) -> Dict[str, Any]:
    """Offline preview used by the simplified "Проверить адрес" feature.

    For a hostname this evaluates domain patterns only.  If resolved_ip is
    supplied (the live application can resolve through its own resolver), IP
    rules are evaluated afterwards, mirroring sing-box's domain-before-IP rule
    order.  Without resolved_ip an unmatched hostname reports the fallback.
    """
    records = _pattern_records(profile, fixture_lists)
    domain_patterns = [r for r in records if r["kind"] == "domain"]
    ip_patterns = [r for r in records if r["kind"] == "ip"]
    kind, parsed = parse_address_input(value)
    default_target = canonical_target(profile["defaultTarget"])

    def result(stage: str, winner: Optional[Dict[str, Any]], normalized: str, reason: str) -> Dict[str, Any]:
        return {
            "input": value,
            "normalized": normalized,
            "stage": stage,
            "ruleId": winner["ruleId"] if winner else None,
            "target": canonical_target(winner["target"]) if winner else default_target,
            "reason": reason,
        }

    if kind == "domain":
        winner = _winner_domain(domain_patterns, parsed)
        if winner:
            dom = winner["domain"]
            detail = "exact" if winner["exact"] else "suffix"
            reason = f"domain {detail} {dom} matched rule {winner['ruleId']} from {winner['source']}"
            return result("domain", winner, parsed, reason)
        if resolved_ip:
            try:
                ip = ipaddress.ip_address(resolved_ip.strip())
            except ValueError as exc:
                raise RuleModelError(f"resolvedIp is not an IP address: {resolved_ip!r}") from exc
            ip_winner = _winner_ip(ip_patterns, ip)
            if ip_winner:
                reason = f"no domain rule; resolved IP {ip} matched {ip_winner['cidr']} in rule {ip_winner['ruleId']}"
                return result("ip", ip_winner, parsed, reason)
            return result("fallback", None, parsed, f"no domain rule and resolved IP {ip} matched no IP rule")
        has_ip_rules = bool(ip_patterns)
        reason = "no enabled domain rule matched; fallback rule applies"
        if has_ip_rules:
            reason += " (IP rules may still match after DNS resolution)"
        return result("fallback", None, parsed, reason)

    winner = _winner_ip(ip_patterns, parsed)
    if winner:
        reason = f"IP {parsed} matched {winner['cidr']} in rule {winner['ruleId']}"
        return result("ip", winner, str(parsed), reason)
    return result("fallback", None, str(parsed), "no enabled IP rule matched; fallback rule applies")


# ---------------------------------------------------------------------------
# Pseudo compilation (the shape sing-box generation follows)
# ---------------------------------------------------------------------------


def compile_route(profile: Dict[str, Any], fixture_lists: Dict[str, List[str]]) -> Dict[str, Any]:
    """Compile patterns into ordered specificity tiers.

    Domain tiers (labels, exact) run from most to least specific, then IP tiers
    by prefix length, then final.  Patterns assigned to different targets in the
    same tier are disjoint by construction; this is a reference representation,
    not the final sing-box JSON.
    """
    records = _pattern_records(profile, fixture_lists)
    domain_winners: Dict[Tuple[str, bool], Dict[str, Any]] = {}
    for pattern in (r for r in records if r["kind"] == "domain"):
        key = (pattern["domain"], bool(pattern["exact"]))
        current = domain_winners.get(key)
        if current is None or _domain_sort_key(pattern) > _domain_sort_key(current):
            domain_winners[key] = pattern
    domain_tiers: Dict[Tuple[int, int], Dict[str, List[str]]] = {}
    for pattern in domain_winners.values():
        tier_key = (pattern["labels"], int(pattern["exact"]))
        target_key = json.dumps(pattern["target"], sort_keys=True)
        bucket = domain_tiers.setdefault(tier_key, {}).setdefault(target_key, [])
        if pattern["domain"] not in bucket:
            bucket.append(pattern["domain"])

    ip_winners: Dict[Tuple[int, str], Dict[str, Any]] = {}
    for pattern in (r for r in records if r["kind"] == "ip"):
        key = (pattern["version"], pattern["cidr"])
        current = ip_winners.get(key)
        if current is None or _ip_sort_key(pattern) > _ip_sort_key(current):
            ip_winners[key] = pattern
    ip_tiers: Dict[int, Dict[str, List[str]]] = {}
    for pattern in ip_winners.values():
        target_key = json.dumps(pattern["target"], sort_keys=True)
        bucket = ip_tiers.setdefault(pattern["prefixlen"], {}).setdefault(target_key, [])
        if pattern["cidr"] not in bucket:
            bucket.append(pattern["cidr"])

    compiled_domain_tiers = []
    for (labels, exact), targets in sorted(domain_tiers.items(), key=lambda item: (-item[0][0], -item[0][1])):
        rules = []
        for target_key in sorted(targets):
            rules.append({
                "match": {"kind": "exact" if exact else "suffix", "labels": labels},
                "domains": sorted(targets[target_key]),
                "target": json.loads(target_key),
            })
        compiled_domain_tiers.append({"labels": labels, "exact": bool(exact), "rules": rules})

    compiled_ip_tiers = []
    for prefixlen, targets in sorted(ip_tiers.items(), key=lambda item: -item[0]):
        rules = []
        for target_key in sorted(targets):
            rules.append({
                "match": {"kind": "cidr", "prefixlen": prefixlen},
                "cidrs": sorted(targets[target_key]),
                "target": json.loads(target_key),
            })
        compiled_ip_tiers.append({"prefixlen": prefixlen, "rules": rules})

    return {
        "domainTiers": compiled_domain_tiers,
        "ipTiers": compiled_ip_tiers,
        "final": canonical_target(profile["defaultTarget"]),
    }


def lookup_compiled(compiled: Dict[str, Any], value: str) -> Dict[str, Any]:
    """Look up a host or IP literal in a compiled pseudo-route (no resolved_ip)."""
    kind, parsed = parse_address_input(value)
    if kind == "domain":
        for tier in compiled["domainTiers"]:
            for group in tier["rules"]:
                for domain in group["domains"]:
                    if tier["exact"]:
                        matched = parsed == domain
                    else:
                        matched = parsed == domain or parsed.endswith("." + domain)
                    if matched:
                        return {"stage": "domain", "target": canonical_target(group["target"])}
    else:
        for tier in compiled["ipTiers"]:
            for group in tier["rules"]:
                for cidr in group["cidrs"]:
                    net = ipaddress.ip_network(cidr)
                    if net.version == parsed.version and parsed in net:
                        return {"stage": "ip", "target": canonical_target(group["target"])}
    return {"stage": "fallback", "target": canonical_target(compiled["final"])}


# ---------------------------------------------------------------------------
# Conflicts
# ---------------------------------------------------------------------------


def _unique_rule_patterns(records: List[Dict[str, Any]]) -> Dict[int, Dict[str, Any]]:
    """Per rule index, deduplicated domain and IP pattern records."""
    result: Dict[int, Dict[str, Any]] = {}
    for rec in records:
        bucket = result.setdefault(rec["ruleIndex"], {"ruleId": rec["ruleId"], "target": rec["target"], "domain": [], "ip": []})
        if rec["kind"] == "domain":
            key = (rec["domain"], bool(rec["exact"]))
            existing = {k for k, _ in bucket["domain"]}
            if key not in existing:
                bucket["domain"].append((key, rec))
        else:
            key = rec["cidr"]
            existing = {k for k, _ in bucket["ip"]}
            if key not in existing:
                bucket["ip"].append((key, rec))
    return result


def _domain_overlap(p: Dict[str, Any], q: Dict[str, Any]) -> Optional[str]:
    """Return a host covered by both domain patterns, or None."""
    pd, qd = p["domain"], q["domain"]
    if p["exact"] and q["exact"]:
        return pd if pd == qd else None
    if p["exact"]:
        return pd if (pd == qd or pd.endswith("." + qd)) else None
    if q["exact"]:
        return qd if (qd == pd or qd.endswith("." + pd)) else None
    if pd == qd or pd.endswith("." + qd):
        return pd
    if qd.endswith("." + pd):
        return qd
    return None


def find_conflicts(profile: Dict[str, Any], fixture_lists: Dict[str, List[str]]) -> List[Dict[str, Any]]:
    """Find overlapping enabled rules with different effective targets."""
    records = _pattern_records(profile, fixture_lists)
    by_rule = _unique_rule_patterns(records)
    indexes = sorted(by_rule)
    conflicts: List[Dict[str, Any]] = []
    for pos_a, idx_a in enumerate(indexes):
        a = by_rule[idx_a]
        for idx_b in indexes[pos_a + 1:]:
            b = by_rule[idx_b]
            if a["target"] == b["target"]:
                continue
            # Domain overlaps -------------------------------------------------
            count = 0
            examples: List[Dict[str, Any]] = []
            seen_hosts = set()
            for _, p in a["domain"]:
                for _, q in b["domain"]:
                    host = _domain_overlap(p, q)
                    if host is None:
                        continue
                    count += 1
                    if host not in seen_hosts and len(examples) < 5:
                        seen_hosts.add(host)
                        winner = _winner_domain([r for r in records if r["kind"] == "domain"], host)
                        examples.append({
                            "address": host,
                            "winnerRuleId": winner["ruleId"] if winner else None,
                            "winnerTarget": canonical_target(winner["target"]) if winner else None,
                            "aSource": p["source"],
                            "bSource": q["source"],
                        })
            if count:
                conflicts.append({
                    "ruleAId": a["ruleId"], "ruleAIndex": idx_a,
                    "ruleBId": b["ruleId"], "ruleBIndex": idx_b,
                    "kind": "domain", "overlapCount": count, "examples": examples,
                })
            # IP overlaps -----------------------------------------------------
            count = 0
            examples = []
            seen_ips = set()
            for _, p in a["ip"]:
                for _, q in b["ip"]:
                    if p["version"] != q["version"] or not p["network"].overlaps(q["network"]):
                        continue
                    count += 1
                    sample_net = p["network"] if p["prefixlen"] >= q["prefixlen"] else q["network"]
                    sample_ip = sample_net.network_address
                    sample_text = str(sample_ip)
                    if sample_text not in seen_ips and len(examples) < 5:
                        seen_ips.add(sample_text)
                        winner = _winner_ip([r for r in records if r["kind"] == "ip"], sample_ip)
                        examples.append({
                            "address": sample_text,
                            "winnerRuleId": winner["ruleId"] if winner else None,
                            "winnerTarget": canonical_target(winner["target"]) if winner else None,
                        })
            if count:
                conflicts.append({
                    "ruleAId": a["ruleId"], "ruleAIndex": idx_a,
                    "ruleBId": b["ruleId"], "ruleBIndex": idx_b,
                    "kind": "ip", "overlapCount": count, "examples": examples,
                })
    conflicts.sort(key=lambda c: (c["ruleAIndex"], c["ruleBIndex"], c["kind"]))
    return conflicts


__all__ = [
    "PROFILE_SCHEMA", "EXPORT_SCHEMA", "SCHEMA_VERSION", "RuleModelError",
    "normalize_domain", "normalize_connection_ref", "validate_target",
    "canonical_target", "normalize_addresses", "validate_profile",
    "normalize_fixture", "parse_address_input", "check_address",
    "compile_route", "lookup_compiled", "find_conflicts",
]
