"""The rules repository's workflow task: rules/rules.toml -> generated/rules/ -> published to the repository.

    python3 -m proxy_tools.rules.task

It runs in the repository's workflow (`.github/workflows/rules.yml`, shipped with the app and synced by
repo_sync.py), never in the app: the rules are not built on the machine that edits them. The project root
(PROXY_TOOLS_ROOT) is the repository's checkout; its inputs are what the app synced:

    rules/rules.toml     the rule groups and their sources
    rules/custom/*.json  hand-written sources rules.toml points at by path
    config/settings.json the special groups' names and emoji (repo_sync.reduced_settings)

Build
-----
Reads rules.toml, fetches every source it lists, merges each block's rules, and writes them under generated/rules split
by rule type and by client format. A block's rules are divided into up to three rule-sets by what they match on --
`<n>_process`, `<n>_domain` and `<n>_ip` (see rule_types.py) -- since downstream tooling routes the kinds differently:

    generated/rules/singbox/<tag>.srs   sing-box compiled binaries, each with the <tag>.json it was compiled from
    generated/rules/surge/<tag>.conf    Surge classical directive files
    generated/rules/mihomo/<tag>.mrs    mihomo compiled rule-providers (domain and ip only), each with the <tag>.yaml
                                        payload it was converted from
    generated/rules/source/<tag>.json   canonical documents, pre-compile
    generated/rules/remote/**           raw per-source byte mirror
    generated/rules/custom/**           verbatim mirror of rules/custom/, published flat like singbox/surge/mihomo
                                        above, so each file gets its own stable per-tag CDN URL
    generated/rules/singbox.json        aggregate sing-box route config
    generated/rules/surge.conf          aggregate Surge route config
    generated/rules/mihomo.yaml         aggregate mihomo rule-providers + rules
    generated/rules/rules.sha256        the digest of the inputs (route_output.rules_digest), which the app compares
                                        with its own to know the snapshot was built from the rules it holds

The three aggregates stay flat at the root; everything else is nested. This is exactly the layout published to the
repository, so publishing is a direct, unmodified copy of the tree. Every platform is built: the repository holds all
of them.

Publish
-------
The release tag (`v<YYYYMMDD>_<HHMMSS><ms>`, github.new_release_tag) is computed first and every URL the build writes
carries it. Before anything is pushed, every rule-set URL the aggregates carry is checked against the files about to
be published (assemble/verify_urls.py); a mismatch stops the run without publishing. Then the tree is copied into a
checkout of the repository's main branch, committed, pushed and tagged, and the published URLs are checked for CDN
reachability (github.publish_rules). A failed source with no cached copy fails the run: nothing falls back to an older
snapshot.

Last, the build is recorded on main: `rules.sha256-tag/<rules.sha256>/<tag>.md` (github.record_build). That is what the
app looks for to know the rules it holds were built, and which tag is the newest built from them.

The token is `GITHUB_TOKEN` of the environment (the workflow maps its `REPO_GITHUB_TOKEN` secret to it: GitHub does not
allow a secret name to start with GITHUB_).

Config read
-----------
    config/settings.json
        "singbox_rule_set_initial_path"  not set in the repository: the aggregates carry no initial_path, and the app
                                         adds its own (local_pull) when it pulls them.

Module layout
-------------
    cli_args.py       the argument parser and IS_GITHUB_ACTIONS
    run_context.py    RunContext: the run's resolved paths
    build.py          per-block fetch/merge/blacklist/write
    route_output.py   the aggregate route configs + rules.sha256
    cdn.py            the CDN URL base
    github.py         publishing to the repository
"""
from __future__ import annotations

import json
import os
import shutil
import sys
from pathlib import Path

from ..assemble.verify_urls import check_urls, failure_message, mihomo_urls, singbox_urls, surge_urls
from ..console import log, phase, Level, Phase
from ..paths import CUSTOM_RULES_DIR
from ..platforms import MIHOMO, PLATFORMS, SINGBOX, describe
from ..proxy.groups_config import load_special_groups, resolve_outbound_display_names
from .binaries import ensure_binary
from .build import BLACKLIST, process_block
from .cdn import is_release_tag, parse_cdn_base_url, resolve_cdn_base_url_ref
from .cli_args import IS_GITHUB_ACTIONS, build_parser
from .fetch_cache import CACHE_TTL_SECONDS, FetchError, source_needs_sing_box
from .github import (PUBLISH_TIMEOUT_SECONDS, TOKEN_ENV, PublishError, cdn_prefix, check_access, check_reachability,
                     get_token, missing_twins, new_release_tag, publish_rules, published_files, record_build,
                     run_url_from_env)
from .publish import cleanup_tmp_dir
from .route_output import write_route_configs, write_rules_hash
from .rules_file import parse_rules_file, slugify_filename, split_url_annotation
from .run_context import RunContext

REPOSITORY_ENV = "GITHUB_REPOSITORY"


def _sync_custom_rules(rules_dir: Path) -> int:
    """Mirror rules/custom/ verbatim into <rules_dir>/custom/.

    rules/custom/*.json are hand-written sources rules.toml points at by project-root-relative path (see
    rules_file.py's docstring on `[[groups.sources]]` `url`). They already feed into the compiled per-tag documents
    under <rules_dir>/source/<tag>.json, but that alone never gives the raw, human-authored definitions a URL of their
    own -- `source/` is scratch space excluded from both the published-file manifest and the reachability check.

    Publishing flat under `custom/`, a sibling of `singbox/`/`surge/`/`mihomo/`, gives each file the same kind of
    stable per-tag CDN URL as everything else this task writes -- `<cdn_base>/custom/<n>.json`.

    The directory is replaced, not merged, like the other per-rule-set directories of the publish step, so a file
    removed from the rules doesn't linger in the published copy. A missing or empty CUSTOM_RULES_DIR is not an error:
    rules.toml might reference no local sources at all.

    Returns the number of files copied.
    """
    dest_dir = rules_dir / "custom"
    shutil.rmtree(dest_dir, ignore_errors=True)
    if not CUSTOM_RULES_DIR.is_dir():
        return 0
    files = sorted(p for p in CUSTOM_RULES_DIR.iterdir() if p.is_file())
    if not files:
        return 0
    dest_dir.mkdir(parents=True, exist_ok=True)
    for src in files:
        shutil.copy2(src, dest_dir / src.name)
    return len(files)


def _resolve_tool(tool: str, *, explicit: str | None, needed: bool, skip_reason: str,
                  ctx: RunContext, env_var: str) -> str | None:
    """The sing-box/mihomo executable to use: an explicit --*-bin path wins; a tool no platform needs is skipped;
    --no-auto-bin resolves it from the environment/PATH; otherwise it is downloaded and verified. None when a needed
    tool cannot be run: a publish replaces the rule-set folders, so a run without its compiler must not publish."""
    if not needed and not explicit:
        log(skip_reason, level=Level.INFO, phase=Phase.INIT)
        return tool
    if explicit:
        found = explicit
    elif ctx.args.no_auto_bin:
        found = os.environ.get(env_var, tool)
    else:
        found = ensure_binary(tool, bin_dir=ctx.bin_dir, cache_dir=ctx.cache_dir,
                              project_root=ctx.project_root, ttl_seconds=ctx.args.ttl_seconds,
                              timeout=ctx.args.timeout)
    if needed and not (found and shutil.which(found)):
        log(f"{tool} is needed for {describe(ctx.platforms)} but no runnable executable was found or installed "
            f"-- stopping before anything is built or published", level=Level.FATAL, phase=Phase.INIT)
        return None
    return found or tool


def _log_startup(ctx: RunContext, blacklist_patterns: list[str]) -> None:
    args = ctx.args
    log(f"source cache TTL: {args.ttl_seconds}s" + ("" if args.ttl_seconds else " (always live-refetch)"),
        level=Level.INFO, phase=Phase.INIT)
    if blacklist_patterns:
        log(f"blacklist: {', '.join(blacklist_patterns)}", level=Level.INFO, phase=Phase.INIT)
    if get_token():
        log(f"{TOKEN_ENV} detected -- GitHub API/asset requests will be authenticated (higher rate limit, faster "
            "asset delivery)", level=Level.INFO, phase=Phase.INIT)


def _process_blocks(ctx: RunContext, blocks: list, sing_box_bin: str, mihomo_bin: str,
                    blacklist_patterns: list[str]) -> tuple[list, str | None]:
    """Fetch, merge and write every block. Returns (block_results, fatal_error): a FetchError has no cache fallback
    for its source, so it aborts rather than silently building an incomplete rules_dir."""
    args = ctx.args
    block_results: list = []
    try:
        for i, block in enumerate(blocks, 1):
            log(f"[block {i}/{len(blocks)}] {slugify_filename(block.name)}", level=Level.STEP, phase=Phase.FETCH)
            written_tags = process_block(
                block, project_root=ctx.project_root, rules_dir=ctx.rules_dir,
                cache_dir=ctx.cache_dir, tmp_dir=ctx.tmp_dir,
                sing_box_bin=sing_box_bin, mihomo_bin=mihomo_bin,
                ttl_seconds=args.ttl_seconds, timeout=args.timeout,
                blacklist_patterns=blacklist_patterns, fetch_concurrency=args.fetch_concurrency,
                remote_dir=ctx.remote_dir, platforms=ctx.platforms)
            block_results.append((block, written_tags))
    except FetchError as e:
        log(f"aborting build: {e}", level=Level.FATAL, phase=Phase.FETCH)
        return block_results, str(e)
    return block_results, None


def _write_aggregates(ctx: RunContext, block_results: list, rules_bytes: bytes) -> None:
    """Everything written after the per-block files: the aggregate route configs, rules.sha256 and the custom/
    mirror."""
    rules_dir = ctx.rules_dir
    # The ref of every URL is the run's release tag; settings.json holds no 'rules_cdn_ref' here, so the default
    # ('tag') keeps it.
    cdn_base_url = resolve_cdn_base_url_ref(ctx.args.cdn_base_url, ctx.settings_path, ctx.args.timeout)
    outbound_names = resolve_outbound_display_names(load_special_groups(ctx.settings_path))
    write_route_configs(block_results, rules_dir=rules_dir, cdn_base_url=cdn_base_url, initial_path_prefix="",
                        platforms=ctx.platforms, outbound_names=outbound_names)
    rules_hash = write_rules_hash(rules_bytes, rules_dir, outbound_names, CUSTOM_RULES_DIR)
    log(f"wrote {rules_dir / 'rules.sha256'} ({rules_hash})", level=Level.SUCCESS, phase=Phase.WRITE)

    custom_count = _sync_custom_rules(rules_dir)
    if custom_count:
        log(f"mirrored {custom_count} file(s) from {CUSTOM_RULES_DIR} into {rules_dir / 'custom'}",
            level=Level.SUCCESS, phase=Phase.WRITE)
    else:
        log(f"no files in {CUSTOM_RULES_DIR} -- nothing mirrored into {rules_dir / 'custom'}",
            level=Level.INFO, phase=Phase.WRITE)


def _clean_rules_dir(rules_dir: Path) -> None:
    """A build starts from an empty rules directory: what an earlier run left there (a rule-set that no longer
    exists, say) would be published along with the new files. Hidden entries (the scratch directory) stay."""
    if not rules_dir.is_dir():
        return
    for entry in rules_dir.iterdir():
        if entry.name.startswith("."):
            continue
        if entry.is_dir() and not entry.is_symlink():
            shutil.rmtree(entry, ignore_errors=True)
        else:
            entry.unlink(missing_ok=True)


_AGGREGATE_URLS = (("singbox.json", "singbox", singbox_urls), ("surge.conf", "surge", surge_urls),
                   ("mihomo.yaml", "mihomo", mihomo_urls))


def _verify_before_publish(ctx: RunContext) -> bool:
    """The assemble stage's URL gate over the aggregates, run before anything is pushed: every rule-set URL they
    carry is well formed for the run's CDN base and names a file this run is about to publish. A snapshot that fails
    it is never pushed. False when it fails."""
    rules_dir = ctx.rules_dir
    base = resolve_cdn_base_url_ref(ctx.args.cdn_base_url, ctx.settings_path, ctx.args.timeout)
    manifest = published_files(rules_dir)
    problems: list[str] = []
    lacking = missing_twins(manifest)
    if lacking:
        shown = ", ".join(lacking[:3]) + (", ..." if len(lacking) > 3 else "")
        problems.append(f"{len(lacking)} compressed rule file(s) have no uncompressed file of the same name beside "
                        f"them ({shown}).")
    for filename, platform, urls_of in _AGGREGATE_URLS:
        path = rules_dir / filename
        if platform not in ctx.platforms or not path.is_file():
            continue
        try:
            text = path.read_text(encoding="utf-8")
            urls = urls_of(json.loads(text) if filename.endswith(".json") else text)
        except (OSError, ValueError) as exc:
            problems.append(f"{filename} cannot be read back: {exc}")
            continue
        found = check_urls(urls, base, manifest)
        if found:
            problems.append(failure_message(filename, found))
    if not problems:
        return True
    log("not publishing: " + " ".join(problems), level=Level.FATAL, phase=Phase.PUBLISH)
    return False


def _publish(ctx: RunContext, owner_repo: str, tag: str, token: str) -> bool:
    """Publishes the finished rules directory. False when publishing failed."""
    with phase(Phase.PUBLISH, label=f"PUBLISH rules ({owner_repo})") as p:
        try:
            published, changed = publish_rules(rules_dir=ctx.rules_dir, rules_file=ctx.rules_file,
                                               owner_repo=owner_repo, tag=tag, token=token,
                                               timeout=PUBLISH_TIMEOUT_SECONDS)
        except PublishError as exc:
            log(str(exc), level=Level.FATAL, phase=Phase.PUBLISH)
            return False
        check_reachability(published.cdn_base, published.files)
        # Last: the marker tells the app these rules were built, so it comes once everything it names is published.
        try:
            digest = (ctx.rules_dir / "rules.sha256").read_text(encoding="utf-8").strip()
            record_build(owner_repo=owner_repo, digest=digest, tag=tag, token=token,
                         timeout=PUBLISH_TIMEOUT_SECONDS, run_url=run_url_from_env())
        except (PublishError, OSError) as exc:
            log(f"the rules were published, but their build could not be recorded: {exc}",
                level=Level.FATAL, phase=Phase.PUBLISH)
            return False
        p.summarize(f"{len(published.files)} file(s) under tag {tag}"
                    + ("" if changed else " (no changes to the branch)"))
    return True


def run(ctx: RunContext, owner_repo: str, tag: str, token: str) -> int:
    args, platforms, rules_dir, rules_file = ctx.args, ctx.platforms, ctx.rules_dir, ctx.rules_file
    blacklist_patterns = ([] if args.no_default_blacklist else list(BLACKLIST)) + args.blacklist
    if args.ttl_seconds is None:
        args.ttl_seconds = CACHE_TTL_SECONDS if IS_GITHUB_ACTIONS else 0
    _log_startup(ctx, blacklist_patterns)

    if not rules_file.is_file():
        log(f"rules file not found: {rules_file}", level=Level.FATAL, phase=Phase.INIT)
        return 1
    rules_bytes = rules_file.read_bytes()
    try:
        blocks = parse_rules_file(rules_bytes.decode("utf-8"))
    except ValueError as e:
        log(f"{rules_file}: {e}", level=Level.FATAL, phase=Phase.INIT)
        return 1
    if not blocks:
        log(f"{rules_file} contains no '[[groups]]' entries -- nothing to build", level=Level.WARNING,
            phase=Phase.INIT)
        return 0
    names = ", ".join(slugify_filename(b.name) for b in blocks)
    log(f"parsed {len(blocks)} group(s) from {rules_file.name}: {names}", level=Level.INFO, phase=Phase.INIT)

    # sing-box compiles .srs for the singbox platform, and decompiles any .srs *source* for every platform; mihomo
    # compiles .mrs for mihomo only.
    srs_sources = any(source_needs_sing_box(split_url_annotation(entry)[0])
                      for block in blocks for entry in block.urls)
    sing_box_bin = _resolve_tool(
        "sing-box", explicit=args.sing_box_bin, needed=SINGBOX in platforms or srs_sources,
        skip_reason=f"sing-box not needed for {describe(platforms)} (no .srs output, no .srs source) -- skipping",
        ctx=ctx, env_var="SING_BOX_BIN")
    mihomo_bin = _resolve_tool(
        "mihomo", explicit=args.mihomo_bin, needed=MIHOMO in platforms,
        skip_reason=f"mihomo not needed for {describe(platforms)} (no .mrs output) -- skipping",
        ctx=ctx, env_var="MIHOMO_BIN")
    if sing_box_bin is None or mihomo_bin is None:
        return 1

    _clean_rules_dir(rules_dir)
    block_results, fatal_error = _process_blocks(ctx, blocks, sing_box_bin, mihomo_bin, blacklist_patterns)
    cleanup_tmp_dir(ctx.tmp_dir)
    if fatal_error:
        return 1
    _write_aggregates(ctx, block_results, rules_bytes)
    log("all blocks processed", level=Level.SUCCESS, phase=Phase.WRITE)
    if not (_verify_before_publish(ctx) and _publish(ctx, owner_repo, tag, token)):
        return 1
    return 0


def _repository(args) -> str:
    """`<owner>/<repo>` the task publishes to: the workflow's own repository, else the one the CDN base names."""
    return os.environ.get(REPOSITORY_ENV, "").strip() or parse_cdn_base_url(args.cdn_base_url)[0]


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    ctx = RunContext.from_args(args, tuple(PLATFORMS))
    owner_repo = _repository(args)
    tag = new_release_tag()
    # Every URL this run writes carries the run's tag; the prefix is the repository's own CDN address.
    args.cdn_base_url = f"{cdn_prefix(owner_repo)}@{tag}"
    log(f"project root: {ctx.project_root}", level=Level.STEP, phase=Phase.INIT)
    log(f"publishing {describe(ctx.platforms)} to {owner_repo} as {tag}", level=Level.INFO, phase=Phase.INIT)

    token = get_token()
    problem = None
    if not is_release_tag(tag):
        problem = f"cannot publish under {tag!r}: not a release tag"
    elif token is None:
        problem = f"publishing needs {TOKEN_ENV} in the environment: no token was found"
    else:
        try:
            check_access(owner_repo, token, args.timeout)
        except PublishError as exc:
            problem = str(exc)
    if problem is not None:
        log(problem, level=Level.FATAL, phase=Phase.PUBLISH)
        return 1
    return run(ctx, owner_repo, tag, token or "")


if __name__ == "__main__":
    sys.exit(main())
