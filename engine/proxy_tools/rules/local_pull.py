"""The last step of the rules stage: pull the snapshot the rules repository built into --rules-dir.

The rules are built by the repository's workflow (task.py); this module only takes what it published, once the
repository has recorded a build of the rules the workspace holds (repo_sync.built_tag, repo_sync.wait_for_build). Which snapshot -- that tag or the
'main' branch -- is decided by settings.json's 'rules_cdn_ref' alone (cdn.load_rules_cdn_ref_mode()); --cdn-base-url
contributes only the owner/repo.

What a pull brings is what a local run needs: the aggregate configs plus every per-block file under singbox/, surge/
and mihomo/ (publish.pull_published_snapshot). The tag is immutable, so the whole pulled set is one snapshot.

The directory records which tag it holds (sync_state.py). A run that finds the tag the repository built from these
rules already held, for the same rule-set inputs, pulls nothing; a newer build of them (the repository rebuilds on a
schedule, to follow the third-party sources) is pulled. 'main' (rules_cdn_ref) moves under a name that does not change,
so it is always pulled.

The pulled snapshot is checked against the workspace's own digest (route_output.rules_digest): a snapshot built from
other rules is refused, never used. A failed pull fails the stage; nothing falls back to an older snapshot, since an
older one may not reflect the rules as they stand now.

What was pulled is recorded (github.write_record) so the assemble stage names its tag and checks every rule-set URL
of the configs against the files the snapshot holds.
"""
from __future__ import annotations

from pathlib import Path

from ..console import log, phase, Level, Outcome, Phase
from ..paths import CUSTOM_RULES_DIR
from ..platforms import SINGBOX, describe
from ..proxy.groups_config import load_special_groups, resolve_outbound_display_names
from .cdn import is_release_tag, load_rules_cdn_ref_mode, parse_cdn_base_url
from .fetch_cache import FetchError
from .github import Published, cdn_prefix, clear_record, published_files, write_record
from .initial_path import (load_singbox_rule_set_initial_path, seed_initial_paths,
                           sync_singbox_rule_set_initial_path)
from .publish import pull_published_snapshot
from .route_output import rules_file_sha256
from .run_context import StageContext
from .sync_state import SyncState, clear_state, holds, read_state, write_state


def digest_of(rules_file: Path, settings_path: Path) -> str:
    """What the workspace's rule-set inputs hash to now, the value the repository records a build under: rules.toml, the
    local sources beside it and the special groups' names, in the current rule-set layout."""
    outbound_names = resolve_outbound_display_names(load_special_groups(settings_path))
    return rules_file_sha256(rules_file, outbound_names, CUSTOM_RULES_DIR)


def local_digest(ctx: StageContext) -> str:
    return digest_of(ctx.rules_file, ctx.settings_path)


def _apply_initial_path(ctx: StageContext) -> None:
    """Brings singbox.json's initial_path entries and the seeded copies in step with settings.json."""
    if SINGBOX not in ctx.platforms:
        return
    initial_path_prefix = load_singbox_rule_set_initial_path(ctx.settings_path)
    sync_singbox_rule_set_initial_path(ctx.rules_dir / "singbox.json", initial_path_prefix)
    if initial_path_prefix:
        seed_initial_paths(ctx.rules_dir, ctx.rules_dir / "singbox.json")


def _fail(ctx: StageContext, message: str) -> int:
    log(message, level=Level.FATAL)
    ctx.notify(Outcome.FAILURE, "rules fetch failed", message)
    return 1


def pull_built_snapshot(ctx: StageContext, tag: str, digest: str) -> int:
    """Pulls the snapshot of `tag` (or of 'main', per 'rules_cdn_ref') into the rules directory and records it. 0 when
    the directory holds a snapshot built from `digest`, else 1."""
    args, platforms, rules_dir = ctx.args, ctx.platforms, ctx.rules_dir
    owner_repo, _ignored_ref = parse_cdn_base_url(args.cdn_base_url)
    if load_rules_cdn_ref_mode(ctx.settings_path) == "tag":
        label, git_ref = tag, f"refs/tags/{tag}"
    else:
        label, git_ref = "main", "refs/heads/main"
    base = f"{cdn_prefix(owner_repo)}@{label}"
    state = read_state(rules_dir)

    with phase(Phase.PUBLISH, label=f"PUBLISH pull ({owner_repo})") as p:
        if is_release_tag(label) and holds(state, rules_dir, tag=label, digest=digest, platforms=platforms):
            log(f"{rules_dir} already holds {label} for the current rule-set inputs -- nothing to pull",
                level=Level.SUCCESS)
            _apply_initial_path(ctx)
            write_record(rules_dir, Published(base, published_files(rules_dir)))
            p.summarize(f"{label} is current for {describe(platforms)}; nothing pulled")
            ctx.notify(Outcome.SUCCESS, "rules fetch finished", f"{label} is current")
            return 0

        clear_state(rules_dir)    # the directory is about to change; both records come back once it is whole
        clear_record(rules_dir)
        log(f"pulling {owner_repo} at {git_ref}", level=Level.INFO)
        try:
            published_hash = pull_published_snapshot(
                owner_repo=owner_repo, tag=label, git_ref=git_ref, dest_dir=rules_dir,
                timeout=args.timeout, platforms=platforms)
        except FetchError as e:
            return _fail(ctx, f"failed to pull the built rules of {label}: {e}")
        log(f"pulled the {describe(platforms)} rule files for {label}", level=Level.SUCCESS)

        _apply_initial_path(ctx)

        if published_hash != digest:
            return _fail(ctx, f"{label} on {owner_repo} was built from other rules than the workspace holds now -- "
                              f"run the build again once the repository has caught up")

        write_record(rules_dir, Published(base, published_files(rules_dir)))
        if is_release_tag(label):
            write_state(rules_dir, SyncState(label, base, digest, platforms))
        p.summarize(f"pulled {label} for {describe(platforms)} from {owner_repo}")
    ctx.notify(Outcome.SUCCESS, "rules fetch finished", f"pulled {label} from {owner_repo}")
    return 0
