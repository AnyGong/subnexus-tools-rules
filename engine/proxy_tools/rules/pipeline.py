"""The app's rules stage: the rules in the workspace -> the rules repository -> the snapshot it built -> generated/rules/.

Nothing is fetched or compiled on this machine. The rules repository (cdn.CDN_REPO_BASE) builds them in its own
workflow (task.py); this stage makes sure it builds the rules as they stand in the workspace, and takes the result:

    1. sync     repo_sync.sync_repository mirrors rules/ (rules.toml and custom/) into the repository, with the
                special groups' names the build needs and the engine and workflow that run it. A sync that changes
                nothing pushes nothing.
    2. wait     repo_sync.wait_for_build waits until the newest published tag was built from the digest of the
                workspace's inputs (route_output.rules_digest), so the rule files the configs reference are never
                older than the rules the person edited. A build that failed ends the wait with its address.
    3. pull     local_pull.pull_built_snapshot copies the snapshot's aggregates and per-block files into --rules-dir
                (default generated/rules), checks its rules.sha256 against the same digest and records which tag the
                directory holds (sync_state.py) and what it holds (github.write_record), so the assemble stage names
                the tag in every URL and checks every URL against the files.

The directory is the one the assemble stage always reads. After a pull the sing-box aggregate's `initial_path` entries
and their seeded copies follow settings.json's `singbox_rule_set_initial_path` (initial_path.py).

The token is `GITHUB_TOKEN` of the environment: pushing the rules needs write access to the repository. A run without
one, or whose token cannot push, stops before anything else happens.

Platforms
---------
`--platform` (see ../platforms.py) limits the pull to some client formats. The repository always builds all of them.

Config read
-----------
    config/settings.json
        "special_groups"                 synced (names and emoji only) and hashed: the outbound names in the aggregates.
        "singbox_rule_set_initial_path"  see initial_path.load_singbox_rule_set_initial_path().
        "rules_cdn_ref"                  see cdn.load_rules_cdn_ref_mode().

Module layout
-------------
    repo_sync.py      the sync and the wait
    local_pull.py     the pull, the digest and the record
    task.py           what the repository runs (not run by the app)
    cdn.py            the CDN URL base and the "rules_cdn_ref" setting
    publish.py        git-based tag resolution and the snapshot pull
    github.py         the token, git and the publish record
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from ..config_validate import validate_all_configs
from ..console import log, phase, Level, Outcome, Phase
from ..paths import ROOT_DIR, RULES_DIR
from ..platforms import add_platform_argument, describe, resolve_platforms
from .cdn import CDN_BASE_URL_DEFAULT, parse_cdn_base_url
from .fetch_cache import FETCH_TIMEOUT_SECONDS
from .github import PUBLISH_TIMEOUT_SECONDS, TOKEN_ENV, PublishError, check_access, clear_record, get_token
from .local_pull import local_digest, pull_built_snapshot
from .repo_sync import KIT_DIR, PACKAGE_DIR, sync_repository, wait_for_build
from .run_context import StageContext


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Sync the rules to the rules repository, wait for it to build them and pull the result "
                    "into generated/rules/.")
    parser.add_argument("--project-root", type=Path, default=ROOT_DIR)
    parser.add_argument("--rules-file", type=Path, default=None,
                        help="default: <project-root>/rules/rules.toml")
    parser.add_argument("--rules-dir", type=Path, default=None,
                        help="default: <project-root>/generated/rules -- the directory the pulled snapshot is "
                             "written into and the assemble stage reads")
    parser.add_argument("--settings-path", type=Path, default=None,
                        help="default: <project-root>/config/settings.json (a missing file is not an error)")
    parser.add_argument("--cdn-base-url", default=CDN_BASE_URL_DEFAULT,
                        help=f"the rules repository's CDN address (default: {CDN_BASE_URL_DEFAULT}); only its "
                             f"'<owner>/<repo>' part is used: the ref follows settings.json's 'rules_cdn_ref'")
    parser.add_argument("--timeout", type=int, default=FETCH_TIMEOUT_SECONDS)
    parser.add_argument("--notify", action="store_true",
                        help="fire a macOS notification when the run finishes")
    add_platform_argument(parser)
    return parser


def _fail(ctx: StageContext, message: str) -> int:
    log(message, level=Level.FATAL, phase=Phase.PUBLISH)
    ctx.notify(Outcome.FAILURE, "rules sync failed", message)
    return 1


def run(ctx: StageContext) -> int:
    args = ctx.args
    owner_repo, _ref = parse_cdn_base_url(args.cdn_base_url)
    if not ctx.rules_file.is_file():
        return _fail(ctx, f"rules file not found: {ctx.rules_file}")
    token = get_token()
    if token is None:
        return _fail(ctx, f"the rules are built by {owner_repo}, and syncing them needs {TOKEN_ENV} in the "
                          f"environment: no token was found")
    try:
        check_access(owner_repo, token, args.timeout)
    except PublishError as exc:
        return _fail(ctx, str(exc))

    digest = local_digest(ctx)
    with phase(Phase.PUBLISH, label=f"SYNC rules ({owner_repo})") as p:
        try:
            synced = sync_repository(rules_dir=RULES_DIR, settings_path=ctx.settings_path, engine_dir=PACKAGE_DIR,
                                     kit_dir=KIT_DIR, owner_repo=owner_repo, token=token,
                                     timeout=PUBLISH_TIMEOUT_SECONDS)
            tag = wait_for_build(owner_repo, token, digest, synced=synced, timeout=args.timeout)
        except PublishError as exc:
            return _fail(ctx, str(exc))
        p.summarize(f"{tag} was built from the current rules" + (" (synced first)" if synced.changed else ""))
    return pull_built_snapshot(ctx, tag, digest)


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    platforms = resolve_platforms(parser, args)
    ctx = StageContext.from_args(args, platforms)

    # A record belongs to the run that wrote it.
    clear_record(ctx.rules_dir)
    log(f"project root: {ctx.project_root}", level=Level.STEP, phase=Phase.INIT)
    log(f"platforms: {describe(platforms)}", level=Level.INFO, phase=Phase.INIT)
    validate_all_configs(settings_path=ctx.settings_path)
    return run(ctx)


if __name__ == "__main__":
    sys.exit(main())
