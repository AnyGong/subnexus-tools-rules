"""Subscription health check: low-traffic and near-expiry alerts.

Scans the cached subscription YAML that fetch.py writes for remaining
traffic and package expiry, and writes any warnings to
dist/subscription_alert.txt. No fetching, parsing or conversion of its
own -- it only reads the on-disk cache every other stage already produces.

Which node names get scanned
---------------------------
A subscription's proxy list mixes real nodes with provider-supplied
*informational* entries ("剩余流量: 43.29GB", "到期时间: 2026-01-01").
settings.json's "invalid_proxy_node" (its reserved "subscribe" key)
already exists to identify those, so this module reuses that exact
loader rather than re-deriving its own "is this an info node" logic --
the two stages can never disagree. Only names matching it are then
searched with the extraction regexes below.

Alerts
------
  Traffic   remaining < TRAFFIC_ALERT_THRESHOLD_GB (default 1.0 GB)
  Expiry    days left <= EXPIRY_ALERT_THRESHOLD_DAYS (default 1), UTC+8
  Fetch     any name a caller's `fetch_summary` marks "failed" (no live
            fetch, no cache). the assemble stage does no fetching, so it always
            passes fetch_summary=None.

Usage
-----
    python3 -m proxy_tools.subscriptions.health    # standalone
    python3 -m proxy_tools.cli                                 # wired into assemble
"""
from __future__ import annotations

import argparse
import datetime as dt
import re
import sys
from pathlib import Path

import yaml

from ..config_validate import validate_all_configs
from ..console import log, Level, Outcome, Phase, phase, notify_macos
from ..file_io import atomic_write_text
from ..paths import ROOT_DIR, SETTINGS_CONFIG, SUBSCRIPTION_ALERT_FILE, SUBSCRIPTIONS_CACHE_DIR
from ..proxy import outputs
from ..proxy.naming import SUBSCRIBE_INFO_KEY

# Applied only to names that already matched "invalid_proxy_node.subscribe"
# -- these pull out the quantity/date, not merely detect that one is present.
SUBSCRIPTION_TRAFFIC_RE = re.compile(
    r"(?:剩余流量|流量剩余|剩余|Remaining Traffic|Traffic Left)[:：]?\s*([\d.]+)\s*(GB|MB|TB|KB)",
    re.IGNORECASE)
SUBSCRIPTION_EXPIRE_RE = re.compile(
    r"(?:套餐到期|到期时间|Expire Date|过期时间)[:：]?\s*(\d{4}-\d{2}-\d{2})",
    re.IGNORECASE)

TRAFFIC_ALERT_THRESHOLD_GB = 1.0
EXPIRY_ALERT_THRESHOLD_DAYS = 1

_UNIT_TO_GB = {"KB": 1 / 1024**2, "MB": 1 / 1024, "GB": 1, "TB": 1024}


def _unit_to_gb(value: float, unit: str) -> float:
    """Convert a traffic value+unit (KB/MB/GB/TB) to GB."""
    return value * _UNIT_TO_GB.get(unit.upper(), 1)


def check_and_notify_subscription_health(
        subs_dir: Path,
        settings_path: Path,
        alert_file: Path,
        *,
        fetch_summary: dict[str, str] | None = None,
) -> list[str]:
    """Inspect cached subscription YAML for low remaining traffic and
    imminent expiry, folding in any subscription `fetch_summary` marks
    "failed". Writes alert_file when there are alerts and removes it
    otherwise. Returns the alert strings (empty if none)."""
    with phase(Phase.HEALTH):
        alerts: list[str] = []

        if fetch_summary:
            for sub_name, status in fetch_summary.items():
                if status == "failed":
                    alerts.append(
                        f"⚠️ 订阅 [{sub_name}] 本次抓取失败且无可用缓存，已从本次生成的配置中跳过"
                    )

        info_node_patterns = outputs.load_invalid_proxy_node_patterns(
            settings_path).get(SUBSCRIBE_INFO_KEY, [])
        if not info_node_patterns:
            log(f"no 'invalid_proxy_node.subscribe' pattern in {settings_path.name} -- cannot "
                f"tell subscription-info nodes apart from real proxy nodes, skipping "
                f"the traffic/expiry scan", level=Level.WARNING)

        if subs_dir.exists() and info_node_patterns:
            tz_cst = dt.timezone(dt.timedelta(hours=8))
            now_cst = dt.datetime.now(tz_cst)
            for yaml_path in sorted(subs_dir.glob("*.yaml")):
                sub_name = yaml_path.stem
                try:
                    raw = yaml.safe_load(yaml_path.read_text(encoding="utf-8"))
                except Exception as e:
                    log(f"failed to read {yaml_path}: {e}", level=Level.ERROR)
                    continue
                proxies = raw.get("proxies", []) if isinstance(raw, dict) else []
                for p in proxies:
                    name = str(p.get("name", "")).strip()
                    if not any(pat.search(name) for pat in info_node_patterns):
                        continue  # a real proxy node, not an info entry

                    m_traffic = SUBSCRIPTION_TRAFFIC_RE.search(name)
                    if m_traffic:
                        gb_val = _unit_to_gb(float(m_traffic.group(1)), m_traffic.group(2))
                        log(f"[{sub_name}] 剩余流量: {gb_val:.2f} GB", level=Level.DEBUG)
                        if gb_val < TRAFFIC_ALERT_THRESHOLD_GB:
                            alerts.append(
                                f"⚠️ 订阅 [{sub_name}] 剩余流量低于 "
                                f"{TRAFFIC_ALERT_THRESHOLD_GB:.0f} GB (当前剩余: {gb_val:.2f} GB)")

                    m_date = SUBSCRIPTION_EXPIRE_RE.search(name)
                    if m_date:
                        date_str = m_date.group(1)
                        try:
                            exp_date = dt.datetime.strptime(date_str, "%Y-%m-%d").replace(tzinfo=tz_cst)
                            days_left = (exp_date.date() - now_cst.date()).days
                            log(f"[{sub_name}] 套餐到期时间: {date_str} (剩余 {days_left} 天)",
                                level=Level.DEBUG)
                            if days_left <= EXPIRY_ALERT_THRESHOLD_DAYS:
                                alerts.append(
                                    f"⚠️ 订阅 [{sub_name}] 套餐即将到期或已到期 "
                                    f"(到期时间: {date_str}, 剩余 {days_left} 天)")
                        except Exception as e:
                            log(f"failed to parse date {date_str}: {e}", level=Level.ERROR)

        if alerts:
            log(f"{len(alerts)} subscription health alert(s) triggered", level=Level.WARNING)
            for a in alerts:
                log(a, level=Level.WARNING, indent=1)
            atomic_write_text(alert_file, "\n".join(alerts) + "\n")
        else:
            log("no subscription health alerts", level=Level.SUCCESS)
            if alert_file.exists():
                alert_file.unlink()

        return alerts


# ---------------------------------------------------------------------------
# CLI entry point (standalone only -- the assemble stage calls the function above)
# ---------------------------------------------------------------------------

def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Scan cached subscription YAML for low-traffic/soon-to-expire "
                    "warnings and write dist/subscription_alert.txt.")
    parser.add_argument("--project-root", type=Path, default=ROOT_DIR)
    parser.add_argument("--subs-dir", type=Path, default=None,
                        help="default: <project-root>/generated/subscriptions")
    parser.add_argument("--settings-path", type=Path, default=None,
                        help="default: <project-root>/config/settings.json")
    parser.add_argument("--alert-file", type=Path, default=None,
                        help="default: <project-root>/dist/subscription_alert.txt")
    parser.add_argument("--notify", action="store_true",
                        help="fire a macOS notification when the check finishes")
    args = parser.parse_args(argv)

    project_root = args.project_root.resolve()
    subs_dir = args.subs_dir or SUBSCRIPTIONS_CACHE_DIR
    settings_path = args.settings_path or SETTINGS_CONFIG
    alert_file = args.alert_file or SUBSCRIPTION_ALERT_FILE

    validate_all_configs(settings_path=settings_path)

    alerts = check_and_notify_subscription_health(subs_dir, settings_path, alert_file)

    if args.notify:
        title = "subscription health check: OK" if not alerts else "subscription health check: warnings"
        subtitle = None
        if alerts:
            subtitle = alerts[0] if len(alerts) == 1 else f"{len(alerts)} subscription warnings"
        notify_macos(
            Outcome.SUCCESS,
            title,
            "\n".join(alerts) if alerts else "all subscriptions healthy",
            subtitle=subtitle,
            sound="Basso" if alerts else None,
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())