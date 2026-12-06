"""The format-neutral middle of write_singbox()/write_surge().

Both writers run the same sequence over a list of node names:

    1. region grouping                      (regions.json + "region_group")
    2. special groups                       (settings.json "special_groups")
    3. the two fixed policy groups          ("Subscribe"/"Invalid")
    4. the display pass                     (flag-free names, see
                                             region_groups.build_display_names)
    5. rendering every group to the client's own syntax

Only steps 1 (building one region group) and 5 differ per client, so they
are passed in as callables; everything else lives here once. All matching
runs on the ORIGINAL node names; only step 4 renames.

Ordering contract of the rendered groups (see write_singbox()): "Subscribe"
first among policy groups, then the configured special groups, region
groups, "Invalid" last.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable

from ..console import log, Level
from . import groups as special_groups
from .latest_update import latest_update_node_tag
from .naming import INVALID_GROUP_NAME, SUBSCRIBE_GROUP_NAME
from .region_groups import (build_display_names, group_names_by_region, region_label_map,
                            rename_special_groups, select_region_codes)


def fixed_matched_group(name: str, members: list[str]) -> dict[str, Any]:
    """A build_special_groups()-shaped group dict for one of the two fixed
    policy groups (SUBSCRIBE_GROUP_NAME/INVALID_GROUP_NAME), wrapping
    `members` (the bare direct outbound/line tags build_outbounds()/
    build_proxy_lines() already matched) as a plain selector with no
    native per-platform params and no "bridge" restriction."""
    return {
        "name": name,
        "singbox_type": "selector",
        "surge_type": "select",
        "mihomo_type": "select",
        "members": members,
        "singbox": {},
        "surge": {},
        "mihomo": {},
        "bridge": None,
    }


@dataclass
class GroupPlan:
    """Everything decided while names are still original."""
    node_names: list[str]
    region_native: list[Any]          # the client's own region-group objects, original names
    region_group_names: list[str]     # their names, original
    latest_update_tag: str
    special_built: list[dict[str, Any]]
    fixed_groups: list[dict[str, Any]]
    show: Callable[[str], str]        # original name -> display name


@dataclass
class RenderedGroups:
    """Groups rendered in the client's syntax, display names applied."""
    node_names: list[str]             # display names
    region_group_names: list[str]     # display names
    special: list[Any]
    subscribe: list[Any]
    invalid: list[Any]


def plan_groups(node_names: list[str], regions: dict[str, dict[str, Any]],
                region_group: str | None, special_groups_config: dict[str, Any], *,
                latest_update: str, subscribe_tags: list[str], invalid_tags: list[str],
                build_region_groups: Callable[..., list[Any]],
                region_name_of: Callable[[Any], str], region_noun: str) -> GroupPlan:
    """Steps 1-4 above. `build_region_groups(node_names, regions, grouped=,
    codes=)` builds the client's region-group objects; `region_name_of`
    reads one's name; `region_noun` ("selector"/"policy group") only
    words the log lines."""
    grouped_by_region = group_names_by_region(node_names, regions)
    region_codes = select_region_codes(region_group, regions)
    if region_group:
        region_native = build_region_groups(
            node_names, regions, grouped=grouped_by_region, codes=region_codes)
        if region_native:
            log(f"built {len(region_native)} country/region {region_noun}(s) "
                f"from {len(node_names)} node(s)", level=Level.NOTE)
    else:
        region_native = []
        if grouped_by_region:
            log(f"'region_group' is empty or not set in settings.json -- skipping standalone "
                f"country/region {region_noun}(s) (special_groups' 'source': 'proxy' "
                f"patterns still use the underlying region matching)", level=Level.NOTE)

    latest_update_tag = latest_update_node_tag(latest_update)
    # The pool a "source": "node" pattern matches against: every real
    # node's tag PLUS LatestUpdate, which region grouping excludes.
    all_node_names = node_names + [latest_update_tag]

    region_group_names = [region_name_of(g) for g in region_native]
    special_built = special_groups.build_special_groups(
        regions, grouped_by_region, region_group_names,
        special_groups_config, all_node_names=all_node_names)

    # The two fixed policy groups: "Subscribe" (subscription-info nodes,
    # first among policy groups) and "Invalid" (invalid nodes, last).
    fixed_groups = [g for g in (
        fixed_matched_group(SUBSCRIBE_GROUP_NAME, [latest_update_tag] + subscribe_tags)
        if subscribe_tags else None,
        fixed_matched_group(INVALID_GROUP_NAME, invalid_tags) if invalid_tags else None,
    ) if g is not None]

    display = build_display_names(
        node_names, region_label_map(regions, region_codes, grouped_by_region),
        reserved=[g["name"] for g in special_built]
                 + [g["name"] for g in fixed_groups] + [latest_update_tag])
    return GroupPlan(node_names, region_native, region_group_names, latest_update_tag,
                     special_built, fixed_groups, lambda name: display.get(name, name))


def render_groups(plan: GroupPlan,
                  render: Callable[..., list[Any]]) -> RenderedGroups:
    """Step 5: rename everything through the display map, then render the
    special groups and the two fixed ones with
    `render(groups, region_group_names=, all_node_names=)`
    (special_groups_to_singbox_outbounds / special_groups_to_surge_lines)."""
    show = plan.show
    node_names = [show(n) for n in plan.node_names]
    all_node_names = node_names + [plan.latest_update_tag]
    region_group_names = [show(n) for n in plan.region_group_names]
    special_built = rename_special_groups(plan.special_built, show)
    fixed_by_name = {g["name"]: g for g in rename_special_groups(plan.fixed_groups, show)}

    def _render(groups: list[dict[str, Any]]) -> list[Any]:
        return render(groups, region_group_names=region_group_names,
                      all_node_names=all_node_names)

    special = _render(special_built)
    if special:
        log(f"built {len(special)} special group(s) from settings.json's "
            f"'special_groups'", level=Level.NOTE)
    subscribe_group = fixed_by_name.get(SUBSCRIBE_GROUP_NAME)
    subscribe = _render([subscribe_group]) if subscribe_group else []
    invalid_group = fixed_by_name.get(INVALID_GROUP_NAME)
    invalid = _render([invalid_group]) if invalid_group else []
    if subscribe or invalid:
        log(f"built {len(subscribe)} '{SUBSCRIBE_GROUP_NAME}' + "
            f"{len(invalid)} '{INVALID_GROUP_NAME}' fixed policy group(s) from "
            f"'invalid_proxy_node'", level=Level.NOTE)
    return RenderedGroups(node_names, region_group_names, special, subscribe, invalid)
