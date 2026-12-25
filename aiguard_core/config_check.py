"""
Configuration checks: steps 1 and 2 of AI Guard's three-step verification.

    STEP 1  Intake & integrity        size, encoding, SHA-256 and safe parsing. XML with DTDs, entities or
                                      external references is refused, as is JSON with duplicate keys.
    STEP 2  Deterministic evaluation  every format is normalised to the same settings, then run through a
                                      fixed rule table. The same file always gets the same verdict.

Step 3 (freshness, drift, scanner cross-check and four-eyes sign-off) is part of the full platform.
"""
import hashlib
import json
import re

import defusedxml.ElementTree as SafeET
from defusedxml import DTDForbidden, EntitiesForbidden, ExternalReferenceForbidden

MAX_BYTES = 1024 * 1024
MAX_JSON_DEPTH = 30
MAX_XML_NODES = 20000
RETENTION_MIN_DAYS = 90
RETEST_MAX_DAYS = 90
SESSION_MAX_MINUTES = 30
CONFIG_TYPES = ["ai_gateway", "iam_json", "gpo_xml", "firewall_json", "flat_json"]
TYPE_LABELS = {"ai_gateway": "AI gateway config (JSON)", "iam_json": "IAM / Conditional Access (JSON)",
               "gpo_xml": "Group Policy export (XML)", "firewall_json": "Firewall rules (JSON)",
               "flat_json": "Flat control schema (JSON)"}
ADMIN_PORTS = {"22", "23", "3389", "5985", "5986", "445"}


class IntakeError(Exception):
    """Step 1 refused the file."""


# ===========================================================================
# STEP 1 — intake & integrity
# ===========================================================================
def _json_loads_strict(text):
    def no_dupes(pairs):
        keys = [k for k, _ in pairs]
        dup = {k for k in keys if keys.count(k) > 1}
        if dup:
            raise IntakeError(f"Duplicate JSON key(s) {sorted(dup)}: the effective value would be ambiguous.")
        return dict(pairs)
    try:
        obj = json.loads(text, object_pairs_hook=no_dupes)
    except json.JSONDecodeError as e:
        raise IntakeError(f"Malformed JSON: {e.msg} (line {e.lineno}, column {e.colno}).")
    except RecursionError:
        raise IntakeError("JSON nesting is too deep.")

    def depth(o, d=1):
        if d > MAX_JSON_DEPTH:
            raise IntakeError(f"JSON nesting exceeds {MAX_JSON_DEPTH} levels.")
        if isinstance(o, dict):
            for v in o.values():
                depth(v, d + 1)
        elif isinstance(o, list):
            for v in o:
                depth(v, d + 1)
    depth(obj)
    if not isinstance(obj, dict):
        raise IntakeError("The top-level JSON value must be an object.")
    return obj


def _xml_loads_safe(text):
    try:
        root = SafeET.fromstring(text, forbid_dtd=True, forbid_entities=True, forbid_external=True)
    except (DTDForbidden, EntitiesForbidden, ExternalReferenceForbidden) as e:
        raise IntakeError(f"Unsafe XML refused ({type(e).__name__}): DTDs, entities and external references "
                          "are not allowed in uploaded configs (XXE / entity-expansion protection).")
    except SafeET.ParseError as e:
        raise IntakeError(f"Malformed XML: {e}")
    if sum(1 for _ in root.iter()) > MAX_XML_NODES:
        raise IntakeError(f"XML has more than {MAX_XML_NODES} elements.")
    return root


def detect_type(parsed, filename):
    name = (filename or "").lower()
    if not isinstance(parsed, dict):  # XML root element
        return "gpo_xml"
    if isinstance(parsed.get("rules"), list):
        return "firewall_json"
    if isinstance(parsed.get("policies"), list) or "conditionalAccess" in parsed:
        return "iam_json"
    if any(isinstance(parsed.get(k), dict) for k in ("auth", "dlp", "logging", "data", "testing", "devices")):
        return "ai_gateway"
    if any(not isinstance(v, (dict, list)) for v in parsed.values()):
        return "flat_json"
    raise IntakeError("Could not recognise the structure of this configuration file.")


def intake(filename, data: bytes, declared_type="auto"):
    """Returns dict(parsed, text, sha256, size, config_type). Raises IntakeError."""
    size = len(data)
    if size == 0:
        raise IntakeError("The file is empty.")
    if size > MAX_BYTES:
        raise IntakeError(f"File is {size:,} bytes; the limit is {MAX_BYTES:,}.")
    sha = hashlib.sha256(data).hexdigest()
    if b"\x00" in data:
        raise IntakeError("Binary content (NUL bytes) detected; expected a text configuration file.")
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise IntakeError("The file is not valid UTF-8 text.")
    name = (filename or "").lower()
    stripped = text.lstrip()
    if name.endswith(".xml") or stripped.startswith("<"):
        parsed = _xml_loads_safe(text)
        fmt = "xml"
    elif name.endswith(".json") or stripped.startswith("{"):
        parsed = _json_loads_strict(text)
        fmt = "json"
    else:
        raise IntakeError("Unsupported file type: upload a .json or .xml configuration export.")
    ctype = detect_type(parsed, filename) if declared_type in (None, "", "auto") else declared_type
    if ctype not in CONFIG_TYPES:
        raise IntakeError("Unknown configuration type.")
    if (ctype == "gpo_xml") != (fmt == "xml"):
        raise IntakeError(f"The file is {fmt.upper()} but the declared type is {TYPE_LABELS[ctype]}.")
    return {"parsed": parsed, "text": text, "sha256": sha, "size": size, "config_type": ctype, "format": fmt}


# ===========================================================================
# Normalisers: every format -> canonical settings
# ===========================================================================
def _bool(v):
    if isinstance(v, bool):
        return v
    if isinstance(v, (int, float)):
        return bool(v)
    if isinstance(v, str):
        s = v.strip().lower()
        if s in ("true", "yes", "enabled", "on", "1", "required", "enforced"):
            return True
        if s in ("false", "no", "disabled", "off", "0", "not configured", "not required"):
            return False
    return None


def _int(v):
    try:
        return int(float(v))
    except (TypeError, ValueError):
        return None


def _get(d, *path):
    cur = d
    for p in path:
        if not isinstance(cur, dict) or p not in cur:
            return None
        cur = cur[p]
    return cur


def norm_ai_gateway(d):
    s = {}
    pub = _bool(_get(d, "auth", "public_access"))
    if pub is not None:
        s["public_access_denied"] = not pub
    for key, path, conv in [
        ("mfa_required", ("auth", "mfa_required"), _bool),
        ("session_timeout_minutes", ("auth", "session_timeout_minutes"), _int),
        ("dlp_enabled", ("dlp", "enabled"), _bool),
        ("prompt_injection_filter", ("dlp", "prompt_injection_filter"), _bool),
        ("pii_redaction_enabled", ("data", "pii_redaction"), _bool),
        ("data_minimization_applied", ("data", "minimization"), _bool),
        ("logging_enabled", ("logging", "enabled"), _bool),
        ("log_retention_days", ("logging", "retention_days"), _int),
        ("retest_cadence_days", ("testing", "retest_cadence_days"), _int),
        ("findings_tracked_to_closure", ("testing", "findings_tracked"), _bool),
        ("mdm_enrolled_required", ("devices", "mdm_required"), _bool),
        ("unmanaged_device_blocked", ("devices", "block_unmanaged"), _bool),
    ]:
        v = conv(_get(d, *path))
        if v is not None:
            s[key] = v
    if d.get("exported_at"):
        s["exported_at"] = str(d["exported_at"])
    return s


def norm_flat(d):
    mapping = {"deny_public_access": ("public_access_denied", _bool), "require_mfa": ("mfa_required", _bool),
               "session_timeout_minutes": ("session_timeout_minutes", _int),
               "mdm_enrolled": ("mdm_enrolled_required", _bool),
               "unmanaged_device_blocked": ("unmanaged_device_blocked", _bool),
               "dlp_enabled": ("dlp_enabled", _bool),
               "pii_redaction_enabled": ("pii_redaction_enabled", _bool),
               "data_minimization_applied": ("data_minimization_applied", _bool),
               "logging_enabled": ("logging_enabled", _bool),
               "retention_days_meets_policy": ("log_retention_ok", _bool),
               "log_retention_days": ("log_retention_days", _int),
               "retest_cadence_days": ("retest_cadence_days", _int),
               "findings_tracked_to_closure": ("findings_tracked_to_closure", _bool)}
    s = {}
    for k, (canon, conv) in mapping.items():
        if k in d:
            v = conv(d[k])
            if v is not None:
                s[canon] = v
    if d.get("exported_at"):
        s["exported_at"] = str(d["exported_at"])
    return s


def norm_iam(d):
    """Azure-Conditional-Access-style policy list. Only ENABLED policies count."""
    pols = d.get("policies") if isinstance(d.get("policies"), list) else _get(d, "conditionalAccess", "policies") or []
    enabled = [p for p in pols if isinstance(p, dict) and str(p.get("state", "")).lower() == "enabled"]
    s = {}

    def all_apps(p):
        apps = _get(p, "conditions", "applications", "includeApplications") or []
        return any(str(a).lower() in ("all", "*") for a in apps)

    def grants(p):
        return [str(x).lower() for x in (_get(p, "grantControls", "builtInControls") or [])]

    s["mfa_required"] = any("mfa" in grants(p) and all_apps(p) for p in enabled)
    s["mdm_enrolled_required"] = any(("compliantdevice" in grants(p) or "domainjoineddevice" in grants(p))
                                     for p in enabled)
    legacy_block = any("block" in grants(p) and
                       any(str(c).lower() in ("other", "legacy", "exchangeactivesync")
                           for c in (_get(p, "conditions", "clientAppTypes") or [])) for p in enabled)
    anon_block = any("block" in grants(p) and str(_get(p, "conditions", "users", "includeUsers") or "").lower()
                     in ("guestsorexternalusers", "anonymous") for p in enabled)
    s["public_access_denied"] = bool(legacy_block or anon_block)
    s["unmanaged_device_blocked"] = any(
        ("block" in grants(p) and _get(p, "conditions", "devices", "deviceFilter")) or
        ("compliantdevice" in grants(p) and all_apps(p)) for p in enabled)
    freqs = []
    for p in enabled:
        f = _get(p, "sessionControls", "signInFrequency")
        if isinstance(f, dict) and _int(f.get("value")) is not None:
            unit = str(f.get("type", "hours")).lower()
            freqs.append(_int(f["value"]) * (60 if unit.startswith("hour") else 1440 if unit.startswith("day") else 1))
    if freqs:
        s["session_timeout_minutes"] = min(freqs)
    if d.get("exported_at"):
        s["exported_at"] = str(d["exported_at"])
    return s


_GPO_MAP = {  # setting name (lower) -> (canonical key, converter)
    "requiremfa": ("mfa_required", _bool),
    "interactivelogon_machineinactivitylimit": ("session_timeout_minutes", lambda v: (_int(v) or 0) // 60 if _int(v) else None),
    "automdmenrollment": ("mdm_enrolled_required", _bool),
    "blockunmanageddevices": ("unmanaged_device_blocked", _bool),
    "auditlogonevents": ("logging_enabled", lambda v: (str(v).lower() not in ("no auditing", "disabled", "false", "0", "none"))),
    "retentiondays": ("log_retention_days", _int),
    "dlpenabled": ("dlp_enabled", _bool),
    "denyanonymousaccess": ("public_access_denied", _bool),
}


def norm_gpo(root):
    s = {}
    for el in root.iter():
        if el.tag.lower().endswith("setting"):
            name = (el.get("name") or "").strip().lower()
            val = el.get("value") if el.get("value") is not None else (el.get("state") if el.get("state") is not None
                                                                         else (el.text or "").strip())
            if name in _GPO_MAP:
                canon, conv = _GPO_MAP[name]
                v = conv(val)
                if v is not None:
                    s[canon] = v
    if root.get("exported"):
        s["exported_at"] = root.get("exported")
    return s


def norm_firewall(d):
    s = {}
    default = str(d.get("default_inbound", "")).lower()
    if default:
        s["inbound_default_deny"] = default in ("deny", "drop", "block", "reject")
    rules = [r for r in d.get("rules", []) if isinstance(r, dict) and str(r.get("action", "")).lower() == "allow"
             and str(r.get("direction", "inbound")).lower() == "inbound"]
    anyset = ("any", "*", "0.0.0.0/0", "::/0")
    s["any_any_allow"] = any(str(r.get("source", "")).lower() in anyset and
                             str(r.get("port", "")).lower() in ("any", "*", "all", "0-65535") for r in rules)
    exposed = sorted({str(r.get("port")) for r in rules if str(r.get("source", "")).lower() in anyset
                      and str(r.get("port")) in ADMIN_PORTS})
    s["admin_ports_exposed"] = ",".join(exposed)
    s["admin_ports_open_to_any"] = bool(exposed)
    if d.get("exported_at"):
        s["exported_at"] = str(d["exported_at"])
    return s


NORMALISERS = {"ai_gateway": norm_ai_gateway, "flat_json": norm_flat, "iam_json": norm_iam,
               "gpo_xml": norm_gpo, "firewall_json": norm_firewall}


# ===========================================================================
# STEP 2 — deterministic rule table
# ===========================================================================
def _eq(key, want):
    return lambda s: (s[key] == want, s[key])


def _le(key, limit):
    return lambda s: (s[key] <= limit, s[key])


def _retention(s):
    if "log_retention_days" in s:
        return s["log_retention_days"] >= RETENTION_MIN_DAYS, s["log_retention_days"]
    return s["log_retention_ok"] is True, s["log_retention_ok"]


# (rule_id, control, title, severity, required keys (any-of groups handled by `needs`), types, expected, predicate)
RULES = [
    ("AUTH-MFA", "CTRL-AUTH-01", "MFA required for access to the AI perimeter", "High",
     ["mfa_required"], {"ai_gateway", "iam_json", "gpo_xml", "flat_json"}, "true", _eq("mfa_required", True)),
    ("AUTH-PUB", "CTRL-AUTH-01", "Public / anonymous access denied", "Critical",
     ["public_access_denied"], {"ai_gateway", "iam_json", "gpo_xml", "flat_json"}, "true", _eq("public_access_denied", True)),
    ("AUTH-SES", "CTRL-AUTH-01", f"Session timeout <= {SESSION_MAX_MINUTES} minutes", "Low",
     ["session_timeout_minutes"], {"ai_gateway", "iam_json", "gpo_xml"}, f"<= {SESSION_MAX_MINUTES}",
     _le("session_timeout_minutes", SESSION_MAX_MINUTES)),
    ("FW-DEFAULT", "CTRL-AUTH-01", "Firewall default inbound policy is deny", "High",
     ["inbound_default_deny"], {"firewall_json"}, "true", _eq("inbound_default_deny", True)),
    ("FW-ANYANY", "CTRL-AUTH-01", "No any-source / any-port inbound allow rule", "Critical",
     ["any_any_allow"], {"firewall_json"}, "false", _eq("any_any_allow", False)),
    ("FW-ADMIN", "CTRL-AUTH-01", "No admin ports (22/23/445/3389/5985) open to the internet", "Critical",
     ["admin_ports_open_to_any"], {"firewall_json"}, "false", _eq("admin_ports_open_to_any", False)),
    ("BYOD-MDM", "CTRL-BYOD-02", "Device compliance / MDM enrolment required", "High",
     ["mdm_enrolled_required"], {"ai_gateway", "iam_json", "gpo_xml", "flat_json"}, "true", _eq("mdm_enrolled_required", True)),
    ("BYOD-BLOCK", "CTRL-BYOD-02", "Unmanaged devices blocked", "High",
     ["unmanaged_device_blocked"], {"ai_gateway", "iam_json", "gpo_xml", "flat_json"}, "true", _eq("unmanaged_device_blocked", True)),
    ("SEC-DLP", "CTRL-SEC-03", "DLP scanning enabled on chat traffic", "Critical",
     ["dlp_enabled"], {"ai_gateway", "gpo_xml", "flat_json"}, "true", _eq("dlp_enabled", True)),
    ("SEC-PI", "CTRL-SEC-03", "Prompt-injection filter enabled", "High",
     ["prompt_injection_filter"], {"ai_gateway"}, "true", _eq("prompt_injection_filter", True)),
    ("DATA-PII", "CTRL-DATA-04", "PII redaction enabled", "High",
     ["pii_redaction_enabled"], {"ai_gateway", "flat_json"}, "true", _eq("pii_redaction_enabled", True)),
    ("DATA-MIN", "CTRL-DATA-04", "Data minimisation applied", "Medium",
     ["data_minimization_applied"], {"ai_gateway", "flat_json"}, "true", _eq("data_minimization_applied", True)),
    ("LOG-ON", "CTRL-LOG-07", "Logging enabled", "High",
     ["logging_enabled"], {"ai_gateway", "gpo_xml", "flat_json"}, "true", _eq("logging_enabled", True)),
    ("LOG-RET", "CTRL-LOG-07", f"Log retention >= {RETENTION_MIN_DAYS} days", "Medium",
     ["log_retention_days|log_retention_ok"], {"ai_gateway", "gpo_xml", "flat_json"}, f">= {RETENTION_MIN_DAYS}", _retention),
    ("ASS-CAD", "CTRL-ASS-10", f"Retest cadence <= {RETEST_MAX_DAYS} days", "Medium",
     ["retest_cadence_days"], {"ai_gateway", "flat_json"}, f"<= {RETEST_MAX_DAYS}", _le("retest_cadence_days", RETEST_MAX_DAYS)),
    ("ASS-TRK", "CTRL-ASS-10", "Findings tracked to closure", "Medium",
     ["findings_tracked_to_closure"], {"ai_gateway", "flat_json"}, "true", _eq("findings_tracked_to_closure", True)),
]


def evaluate_rules(config_type, settings):
    results = []
    for rid, control, title, sev, needs, types, expected, pred in RULES:
        if config_type not in types:
            continue
        present = all(any(k in settings for k in group.split("|")) for group in needs)
        if not present:
            results.append({"rule_id": rid, "control_id": control, "title": title, "severity": sev,
                            "status": "NOT_PRESENT", "expected": expected, "actual": "<missing>"})
            continue
        ok, actual = pred(settings)
        results.append({"rule_id": rid, "control_id": control, "title": title, "severity": sev,
                        "status": "PASS" if ok else "FAIL", "expected": expected,
                        "actual": str(actual).lower() if isinstance(actual, bool) else str(actual)})
    return results


def aggregate_by_control(results):
    """Per control: PASS only if every rule passes; FAIL if nothing passes and at least one rule
    failed; PARTIAL otherwise (some pass, or some settings absent). A control whose rules are ALL
    absent from the file produces no verdict at all - a file is not evidence about settings it
    never mentions."""
    by = {}
    for r in results:
        by.setdefault(r["control_id"], []).append(r)
    out = {}
    for cid, rs in by.items():
        if all(r["status"] == "NOT_PRESENT" for r in rs):
            continue
        passes = sum(1 for r in rs if r["status"] == "PASS")
        fails = sum(1 for r in rs if r["status"] == "FAIL")
        if passes == len(rs):
            out[cid] = "PASS"
        elif passes == 0 and fails > 0:
            out[cid] = "FAIL"
        else:
            out[cid] = "PARTIAL"
    return out


def check(filename, data: bytes, declared_type="auto"):
    """Run steps 1 and 2 on one file. Raises IntakeError if step 1 refuses it."""
    got = intake(filename, data, declared_type)
    settings = NORMALISERS[got["config_type"]](got["parsed"])
    results = evaluate_rules(got["config_type"], settings)
    return {"config_type": got["config_type"], "sha256": got["sha256"], "size": got["size"],
            "settings": settings, "rules": results, "controls": aggregate_by_control(results)}
