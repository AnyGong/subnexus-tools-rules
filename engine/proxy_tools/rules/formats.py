"""Rule-set format conversion.

The sing-box JSON rule-set document is the canonical form. Everything is
parsed into it and re-serialised back out of it:

    .conf   Surge/Clash classical directive lines ("DOMAIN-SUFFIX,x.com")
    .json   the canonical sing-box rule-set document
    .yaml   mihomo rule-provider payload, classical-directive style
            (read as a source format only; no client file is written as .yaml)
    .srs    sing-box compiled binary, via `sing-box rule-set compile`
    .mrs    mihomo compiled binary, via `mihomo convert-ruleset`

Compiling .srs/.mrs shells out to the corresponding binary; binaries.py
acquires those.
"""
from __future__ import annotations

import concurrent.futures
import ipaddress
import json
import subprocess
from pathlib import Path


def canonical_dump(obj) -> str:
    return json.dumps(obj, ensure_ascii=False, indent=2) + "\n"


# ---------------------------------------------------------------------------
# .conf <-> sing-box JSON
# ---------------------------------------------------------------------------

# Anything not in this map (URL-REGEX, USER-AGENT, DOMAIN-SET, AND/OR
# logic blocks, GEOIP, ...) is logged as skipped, never guessed at.
CONF_TYPE_MAP = {
    "DOMAIN": "domain",
    "HOST": "domain",
    "DOMAIN-SUFFIX": "domain_suffix",
    "HOST-SUFFIX": "domain_suffix",
    "DOMAIN-KEYWORD": "domain_keyword",
    "HOST-KEYWORD": "domain_keyword",
    "IP-CIDR": "ip_cidr",
    "IP-CIDR6": "ip_cidr",
    "IP6-CIDR": "ip_cidr",
    "PROCESS-NAME": "process_name",
}

# Reverse of CONF_TYPE_MAP, for re-serialising back out.
CONF_FIELD_TO_PREFIX = {
    "domain": "DOMAIN",
    "domain_suffix": "DOMAIN-SUFFIX",
    "domain_keyword": "DOMAIN-KEYWORD",
    "ip_cidr": "IP-CIDR",
    "process_name": "PROCESS-NAME",
}


def convert_conf_to_ruleset(text: str):
    """Convert a .conf rule list into a sing-box rule-set document.
    Comments (#, //, ;) and blank lines are ignored. Returns (doc, stats);
    stats records per-field counts and every unmapped line, so nothing is
    dropped without a trace."""
    fields = {"domain": [], "domain_suffix": [], "domain_keyword": [], "ip_cidr": [], "process_name": []}
    skipped_lines = []

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith("//") or line.startswith(";"):
            continue
        parts = [p.strip() for p in line.split(",")]
        rule_type = parts[0].upper() if parts else ""
        value = parts[1] if len(parts) > 1 else ""
        field = CONF_TYPE_MAP.get(rule_type)
        if field is None or not value:
            skipped_lines.append(line)
            continue
        fields[field].append(value)

    rule_obj = {k: v for k, v in fields.items() if v}
    doc = {"version": 1, "rules": [rule_obj] if rule_obj else []}
    stats = {
        "converted_counts": {k: len(v) for k, v in fields.items()},
        "skipped_count": len(skipped_lines),
        "skipped_lines": skipped_lines,
    }
    return doc, stats


def is_ipv6_cidr(value: str) -> bool:
    """True for an IPv6 address or CIDR block. sing-box merges both
    families into one `ip_cidr` array, so the family has to be re-derived
    when writing .conf/.yaml, which need IP-CIDR vs IP-CIDR6."""
    try:
        if "/" in value:
            return ipaddress.ip_network(value, strict=False).version == 6
        return ipaddress.ip_address(value).version == 6
    except ValueError:
        return False


def iter_serialised_rule_lines(doc: dict):
    """Yield (directive_prefix, value) for every rule field in a document.
    `ip_cidr` picks its prefix per value; everything else uses
    CONF_FIELD_TO_PREFIX. Unknown fields are skipped."""
    for rule in doc.get("rules", []):
        if not isinstance(rule, dict):
            continue
        for field, default_prefix in CONF_FIELD_TO_PREFIX.items():
            for value in rule.get(field, []):
                if field == "ip_cidr":
                    prefix = "IP-CIDR6" if is_ipv6_cidr(str(value)) else "IP-CIDR"
                else:
                    prefix = default_prefix
                yield prefix, value


def convert_ruleset_to_conf(doc: dict) -> str:
    """Serialise a sing-box rule-set document into a .conf rule list."""
    lines = [f"{prefix},{value}" for prefix, value in iter_serialised_rule_lines(doc)]
    return "\n".join(lines) + ("\n" if lines else "")


def convert_ruleset_to_yaml(doc: dict) -> str:
    """Serialise a sing-box rule-set document into a mihomo classical-
    behavior rule-provider payload (.yaml): the same directive lines as
    convert_ruleset_to_conf() (`TYPE,value`), one per payload entry,
    single-quoted with '' as the escaped quote -- the same style
    _run_mihomo_convert() writes and parse_yaml_payload()/
    yaml_payload_line_to_rule() read back.

    Used for a kind .mrs can't represent (process_name): unlike .mrs,
    which is compiled from this canonical JSON via compile_to_mrs(), this
    .yaml *is* the mihomo rule-set file itself -- mihomo reads classical
    payloads directly, no compile step.
    """
    lines = ["payload:"]
    for prefix, value in iter_serialised_rule_lines(doc):
        escaped = str(value).replace("'", "''")
        lines.append(f"  - '{prefix},{escaped}'")
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# .yaml (mihomo rule-provider payload) -> sing-box JSON (source format only)
# ---------------------------------------------------------------------------

def _unescape_yaml_scalar(raw: str) -> str:
    """Unquote one payload scalar: single-quoted (with '' as an escaped
    quote), double-quoted or bare, stripping a trailing unquoted
    '# comment'. Single-line flow scalars only."""
    raw = raw.strip()
    if raw and raw[0] not in "'\"":
        hash_idx = raw.find(" #")
        if hash_idx != -1:
            raw = raw[:hash_idx].strip()
    if len(raw) >= 2 and raw[0] == raw[-1] == "'":
        return raw[1:-1].replace("''", "'")
    if len(raw) >= 2 and raw[0] == raw[-1] == '"':
        return raw[1:-1].replace('\\"', '"').replace("\\\\", "\\")
    return raw


def parse_yaml_payload(text: str) -> list:
    """Minimal parser for mihomo-style rule-provider YAML: one top-level
    'payload:' key holding a flat list of scalars. Deliberately not a
    general YAML parser -- only this narrow shape, no library needed."""
    items = []
    in_payload = False
    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if not in_payload:
            if stripped in ("payload:", "payload:[]", "payload: []"):
                in_payload = stripped == "payload:"
            continue
        if stripped.startswith("-"):
            items.append(_unescape_yaml_scalar(stripped[1:].strip()))
        else:
            # Dedented to a new top-level key — payload list has ended.
            in_payload = False
    return items


# A payload line may be classical directive syntax ("DOMAIN-SUFFIX,x.com"),
# mihomo's domain shorthand ("+.x.com" for a suffix, a bare domain for an
# exact match), or a bare CIDR. All three are accepted on read, but only
# classical lines are ever written -- it's the one form that can carry
# every field, so output always round-trips back through this parser.
def yaml_payload_line_to_rule(line: str):
    """Classify one payload line into (field, value), or (None, line) if
    it doesn't match any recognized shorthand."""
    if "," in line:
        rule_type, _, value = line.partition(",")
        field = CONF_TYPE_MAP.get(rule_type.strip().upper())
        value = value.strip()
        if field and value:
            return field, value
        return None, line
    if line.startswith("+.") and len(line) > 2:
        return "domain_suffix", line[2:]
    if any(c in line for c in ("/", ":")) and not line.startswith("http"):
        return "ip_cidr", line
    if line:
        return "domain", line
    return None, line


def convert_yaml_to_ruleset(text: str):
    """Convert a mihomo rule-provider payload into a sing-box rule-set
    document. Returns (doc, stats), same shape as convert_conf_to_ruleset."""
    fields = {"domain": [], "domain_suffix": [], "domain_keyword": [], "ip_cidr": [], "process_name": []}
    skipped_lines = []

    for line in parse_yaml_payload(text):
        field, value = yaml_payload_line_to_rule(line)
        if field is None:
            skipped_lines.append(line)
            continue
        fields[field].append(value)

    rule_obj = {k: v for k, v in fields.items() if v}
    doc = {"version": 1, "rules": [rule_obj] if rule_obj else []}
    stats = {
        "converted_counts": {k: len(v) for k, v in fields.items()},
        "skipped_count": len(skipped_lines),
        "skipped_lines": skipped_lines,
    }
    return doc, stats


# ---------------------------------------------------------------------------
# JSON -> .srs (sing-box binary compile)
# ---------------------------------------------------------------------------

def compile_to_srs(sing_box_bin: str, json_path: Path, srs_path: Path):
    """Compile a sing-box rule-set JSON file into binary .srs.
    Returns (ok, message)."""
    srs_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        result = subprocess.run(
            [sing_box_bin, "rule-set", "compile", str(json_path), "-o", str(srs_path)],
            capture_output=True, text=True, timeout=60,
        )
    except FileNotFoundError:
        return False, (f"'{sing_box_bin}' binary not found on PATH — install the sing-box "
                       f"CLI in the workflow before running this script.")
    except subprocess.TimeoutExpired:
        return False, "compile timed out after 60s"

    if result.returncode != 0:
        return False, (result.stderr or result.stdout or "unknown compile error").strip()
    return True, "ok"


# ---------------------------------------------------------------------------
# JSON -> .mrs (mihomo binary compile)
# ---------------------------------------------------------------------------

def doc_to_mihomo_variants(doc: dict) -> dict:
    """Split a rule-set document into the payload variants .mrs can
    represent.

    mihomo's .mrs only supports the 'domain' and 'ipcidr' behaviors, never
    'classical' -- and feeding it 'classical' doesn't fail cleanly, it
    segfaults on a nil pointer in classicalStrategy.payloadToRule. So a
    mixed rule-set is split into up to two independent payloads instead:

      'domain'  domain / domain_suffix, as '+.example.com' or 'example.com'
      'ipcidr'  ip_cidr, as plain CIDR notation

    domain_keyword / process_name have no equivalent in either and are
    reported back as dropped counts for the caller to log. They survive in
    the .srs output, where sing-box's classical behavior handles them.

    Returns {"domain", "ipcidr", "dropped_keyword", "dropped_process"}.
    """
    domain_lines, ipcidr_lines = [], []
    dropped_keyword = dropped_process = 0

    for rule in doc.get("rules", []):
        if not isinstance(rule, dict):
            continue
        for value in rule.get("domain", []):
            domain_lines.append(value)
        for value in rule.get("domain_suffix", []):
            domain_lines.append(f"+.{value}")
        for value in rule.get("ip_cidr", []):
            ipcidr_lines.append(value)
        dropped_keyword += len(rule.get("domain_keyword") or [])
        dropped_process += len(rule.get("process_name") or [])

    return {
        "domain": domain_lines,
        "ipcidr": ipcidr_lines,
        "dropped_keyword": dropped_keyword,
        "dropped_process": dropped_process,
    }


def _variant_path(path: Path, variant: str) -> Path:
    """Insert '_domain' / '_ipcidr' before a path's suffix. No-op when
    `variant` is falsy."""
    if not variant:
        return path
    return path.with_name(f"{path.stem}_{variant}{path.suffix}")


def _run_mihomo_convert(mihomo_bin: str, behavior: str, payload_lines: list, out_path: Path):
    """Run `mihomo convert-ruleset <behavior> yaml <tmp> <out>` for one
    already-selected 'domain' or 'ipcidr' payload -- never 'classical',
    see doc_to_mihomo_variants(). Returns (ok, message)."""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_yaml_path = out_path.with_suffix(".mihomo_payload.tmp.yaml")
    try:
        with open(tmp_yaml_path, "w", encoding="utf-8") as f:
            f.write("payload:\n")
            for line in payload_lines:
                escaped = line.replace("'", "''")
                f.write(f"  - '{escaped}'\n")

        try:
            result = subprocess.run(
                [mihomo_bin, "convert-ruleset", behavior, "yaml", str(tmp_yaml_path), str(out_path)],
                capture_output=True, text=True, timeout=60,
            )
        except FileNotFoundError:
            return False, (f"'{mihomo_bin}' binary not found on PATH — install the mihomo "
                           f"CLI in the workflow before running this script.")
        except subprocess.TimeoutExpired:
            return False, "compile timed out after 60s"
    finally:
        tmp_yaml_path.unlink(missing_ok=True)

    if result.returncode != 0:
        return False, (result.stderr or result.stdout or "unknown compile error").strip()
    return True, f"ok (behavior={behavior})"


def compile_to_mrs(mihomo_bin: str, json_path: Path, mrs_path: Path, doc: dict = None) -> list:
    """Compile a sing-box rule-set JSON file into one or two .mrs files.

    A rule-set with only domain entries (or only ip_cidr ones) compiles
    straight to mrs_path. A mixed one splits into '<stem>_domain.mrs' and
    '<stem>_ipcidr.mrs' -- see doc_to_mihomo_variants(). domain_keyword /
    process_name entries are dropped, noted in the message.

    Pass `doc` to reuse an already-parsed document instead of re-reading
    json_path.

    Returns [{"variant": "" | "domain" | "ipcidr", "ok", "msg",
    "out_path"}, ...]; "variant" is "" for the unsplit case.
    """
    if doc is None:
        try:
            doc = json.loads(json_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as e:
            return [{"variant": "", "ok": False, "out_path": mrs_path,
                     "msg": f"could not read/parse {json_path.name} for mrs conversion: {e}"}]

    variants = doc_to_mihomo_variants(doc)
    domain_lines, ipcidr_lines = variants["domain"], variants["ipcidr"]
    dropped_note = ""
    dropped_total = variants["dropped_keyword"] + variants["dropped_process"]
    if dropped_total:
        dropped_note = (f" (dropped {dropped_total} domain_keyword/process_name "
                        f"entr{'y' if dropped_total == 1 else 'ies'} — unsupported by "
                        f".mrs domain/ipcidr formats; still present in .srs)")

    if domain_lines and not ipcidr_lines:
        ok, msg = _run_mihomo_convert(mihomo_bin, "domain", domain_lines, mrs_path)
        return [{"variant": "", "ok": ok, "msg": msg + dropped_note, "out_path": mrs_path}]

    if ipcidr_lines and not domain_lines:
        ok, msg = _run_mihomo_convert(mihomo_bin, "ipcidr", ipcidr_lines, mrs_path)
        return [{"variant": "", "ok": ok, "msg": msg + dropped_note, "out_path": mrs_path}]

    if domain_lines and ipcidr_lines:
        # Two independent subprocess calls, so run them concurrently.
        domain_path = _variant_path(mrs_path, "domain")
        ipcidr_path = _variant_path(mrs_path, "ipcidr")
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            domain_future = pool.submit(_run_mihomo_convert, mihomo_bin, "domain", domain_lines, domain_path)
            ipcidr_future = pool.submit(_run_mihomo_convert, mihomo_bin, "ipcidr", ipcidr_lines, ipcidr_path)
            ok_d, msg_d = domain_future.result()
            ok_i, msg_i = ipcidr_future.result()
        return [
            {"variant": "domain", "ok": ok_d, "msg": msg_d + dropped_note, "out_path": domain_path},
            {"variant": "ipcidr", "ok": ok_i, "msg": msg_i, "out_path": ipcidr_path},
        ]

    # Only keyword/process_name entries left, or nothing at all.
    msg = "rule-set is empty after cleanup — nothing to compile into .mrs"
    if dropped_total:
        msg = (f"rule-set contains only domain_keyword/process_name entries "
               f"({dropped_total}) — unsupported by mihomo's mrs domain/ipcidr "
               f"behaviors; skipping .mrs (still covered by .srs)")
    return [{"variant": "", "ok": False, "msg": msg, "out_path": mrs_path}]