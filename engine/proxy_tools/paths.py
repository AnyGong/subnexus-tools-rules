"""Every project path in one place.

Three kinds of location, kept strictly apart:

    config/, templates/, rules/   hand-edited inputs, committed
    generated/                    intermediate build output, disposable
    dist/                         final client configs, published

Every stage takes its paths as arguments and falls back to these defaults,
so nothing here is load-bearing for a caller that passes explicit paths.
"""
from __future__ import annotations

import os
from pathlib import Path

# PROXY_TOOLS_ROOT lets a host (the app) keep the data folders outside the code; unset, the root is derived from this
# file's location.
_ROOT_OVERRIDE = os.environ.get("PROXY_TOOLS_ROOT", "").strip()
ROOT_DIR = Path(_ROOT_OVERRIDE).expanduser().resolve() if _ROOT_OVERRIDE else Path(__file__).resolve().parent.parent

# --- Hand-edited inputs ----------------------------------------------------
CONFIG_DIR = ROOT_DIR / "config"
SUBSCRIPTIONS_CONFIG = CONFIG_DIR / "subscriptions.json"
SETTINGS_CONFIG = CONFIG_DIR / "settings.json"
REGIONS_CONFIG = CONFIG_DIR / "regions.json"

TEMPLATES_DIR = ROOT_DIR / "templates"
SURGE_TEMPLATE = TEMPLATES_DIR / "surge.conf"
SINGBOX_TEMPLATE = TEMPLATES_DIR / "singbox.json"
MIHOMO_TEMPLATE = TEMPLATES_DIR / "mihomo.yaml"

RULES_DIR = ROOT_DIR / "rules"
RULES_FILE = RULES_DIR / "rules.toml"

# Hand-written local rule-set sources referenced from rules.toml via a
# project-root-relative `url` (e.g. "rules/custom/devtools.json"). Mirrored
# verbatim into RULES_OUT_DIR / "custom" by the repository's task -- flat, like
# singbox/surge/mihomo -- so each file is published to the rules CDN repo
# at its own stable per-tag URL. See rules/task.py's _sync_custom_rules().
CUSTOM_RULES_DIR = RULES_DIR / "custom"

# --- Build output ----------------------------------------------------------
GENERATED_DIR = ROOT_DIR / "generated"
SUBSCRIPTIONS_CACHE_DIR = GENERATED_DIR / "subscriptions"

PROXY_OUT_DIR = GENERATED_DIR / "proxy"
PROXY_SINGBOX_OUTPUT = PROXY_OUT_DIR / "singbox.json"
PROXY_SURGE_OUTPUT = PROXY_OUT_DIR / "surge.conf"
PROXY_MIHOMO_OUTPUT = PROXY_OUT_DIR / "mihomo.yaml"
LATEST_UPDATE_STATE = PROXY_OUT_DIR / "latest_update.txt"

# The rules repository's published snapshot as the rules stage pulls it, and the directory the repository's own task
# builds into and publishes verbatim. The assemble stage always reads it.
RULES_OUT_DIR = GENERATED_DIR / "rules"

CACHE_DIR = ROOT_DIR / ".cache" / "rules"

# --- Final output ----------------------------------------------------------
DIST_DIR = ROOT_DIR / "dist"
SUBSCRIPTION_ALERT_FILE = DIST_DIR / "subscription_alert.txt"
BUILD_FAILURE_FILE = DIST_DIR / "build_failure.txt"
