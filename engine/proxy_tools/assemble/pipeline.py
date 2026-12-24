"""Final assembly: merge generated/ output into the committed templates
and write the result to dist/.

Inputs
------
    templates/surge.conf      explicit insertion points, "#import proxy"
                              and "#import rules" (or one "@process",
                              "@domain" or "@ip" marker per rule kind).
                              Marker lines are kept and everything else in
                              the template -- including the static rules
                              between them and the footer after the last
                              one -- is preserved verbatim.
    templates/singbox.json    a JSON object with a top-level "outbounds"
                              array and a "route" object holding
                              "rules"/"rule_set". Any of the three may be
                              absent; it is treated as empty and created.
                              "route.rules" may hold the string
                              "#import rules" (or one "@process", "@domain"
                              or "@ip" string per rule kind) marking where
                              the generated rules go.
    templates/mihomo.yaml     the "proxy-providers", "proxy-groups",
                              "rule-providers" and "rules" properties, with
                              "#import rule-set" (or one "@process", "@domain"
                              or "@ip" marker per rule kind) marking where
                              the generated rules go (see assemble/mihomo.py).

    generated/proxy/surge.conf            from proxy/outputs.write_surge()
    generated/proxy/singbox.json          from proxy/outputs.write_singbox()
    generated/proxy/mihomo.yaml           from proxy/mihomo.write_mihomo()

    Rules aggregates -- surge.conf, singbox.json and mihomo.yaml -- are
    always read from generated/rules (--rules-dir), the directory the rules
    stage pulls the repository's built snapshot into.

    When that directory doesn't exist at all -- e.g. the rules stage
    has never run locally -- all three files are fetched fresh over HTTP
    on every run instead, with nothing cached to disk. That fallback keys
    off the missing DIRECTORY; a missing file inside an existing one is
    just an ERROR and an empty source, per the split below.

Outputs
-------
    dist/surge.conf               template with each source spliced in
                                  directly below its own marker
    dist/singbox.json             template with outbounds and route.rule_set
                                  appended, and the rules in place of the
                                  markers of route.rules (else appended)
    dist/mihomo.yaml              template with providers, groups,
                                  rule-providers and rules spliced in
    dist/singbox-<a>-<b>.json     optional interface-bound variants, when
    dist/surge-<a>-<b>.conf       settings.json sets network_interface_binding
    dist/mihomo-<a>-<b>.yaml      (written for whichever of the three platforms
                                  was built; mihomo's variant sets a top-level
                                  interface-name plus a per-provider override --
                                  see assemble/interfaces.py)
    dist/subscription_alert.txt   written by subscriptions/health.py, run
                                  afterwards and independently; removed
                                  when there are no active alerts

Templates are only ever read, never written back to, so this is safe to
re-run against the same templates and always produces the same output.

Platforms
---------
`--platform` (see platforms.py) limits the merge to some client formats.
Only the chosen formats' templates and generated inputs are read, only their
dist/ files are written (a chosen surge, singbox or mihomo build still writes
its interface-bound variant), and the other formats' existing dist/ files are
left as they are. The subscription health check runs whichever formats were
built. A run clears a stale dist/build_failure.txt only when it covered
every platform: a partial run can't vouch for the formats it skipped.

Best-effort vs fatal
--------------------
A missing or unusable SOURCE file is an ERROR and contributes nothing to
its half of the merge, which lets you rebuild one side without the other
having been generated yet. A missing/unreadable TEMPLATE, a surge template
missing either marker, a mihomo template missing one of its four
properties or its marker, or a singbox template whose "outbounds"/"route"/
"route.rules"/"route.rule_set" is present but the wrong JSON type or whose
"route.rules" markers are bad or incomplete, is
FATAL -- those are structural problems this script can't route around.

Usage
-----
    python3 -m proxy_tools.assemble [--platform surge,singbox,mihomo]
    python3 -m proxy_tools.cli [--platform ...]
"""
from __future__ import annotations

import argparse
import json
import traceback
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from ..config_validate import validate_all_configs
from ..console import log, Level, Outcome, Phase, phase, notify_macos
from ..file_io import atomic_write_text, write_build_failure_file, RULES_FETCH_TIMEOUT_SECONDS
from ..rules.cdn import resolve_cdn_base_url_ref
from ..rules.github import Published, read_record
from ..rules.sync_state import read_state
from ..platforms import (MIHOMO, PLATFORMS, SINGBOX, SURGE, add_platform_argument, describe,
                        resolve_platforms)
from ..paths import (BUILD_FAILURE_FILE, DIST_DIR, MIHOMO_TEMPLATE, PROXY_OUT_DIR,
                    ROOT_DIR, RULES_OUT_DIR, SETTINGS_CONFIG,
                    SINGBOX_TEMPLATE, SUBSCRIPTIONS_CACHE_DIR, SURGE_TEMPLATE)
from ..subscriptions import health
from .build import build_singbox_config, build_surge_config
from .mihomo import build_mihomo_config, verify_mihomo_config
from .interfaces import (apply_mihomo_interface_binding, apply_singbox_interface_binding,
                                  apply_surge_interface_binding, interface_binding_filenames,
                                  load_network_interface_binding)
from .verify import (verify_singbox_blank_outbounds, verify_singbox_duplicate_tags,
                              verify_singbox_policy_groups, verify_surge_blank_policies,
                              verify_surge_duplicate_policies, verify_surge_include_other_group,
                              verify_surge_policy_groups)
from .verify_refs import verify_singbox_references
from .verify_urls import check_urls, failure_message, mihomo_urls, singbox_urls, surge_urls

# Written only on a failed run, and removed by a later successful one --
# the same write-or-remove posture health.py has for its alert file. CI
# emails this file's contents on failure, so it stays short and readable
# except on the unhandled-crash path, which appends a traceback.
BUILD_FAILURE_FILENAME = BUILD_FAILURE_FILE.name

# Appended to a dangling-reference failure: the same check, offline, before
# anything is pushed (see preflight/).
_PREFLIGHT_HINT = (" -- reproduce and get the fix offline with `python3 -m proxy_tools.cli check`"
                   " (it runs this same assemble verification on synthetic nodes)")


def _clear_build_failure_file(dist_dir: Path) -> None:
    """Remove a stale build_failure.txt, so a successful run doesn't leave
    a false failure signal behind for CI or a human to trip over."""
    failure_file = dist_dir / BUILD_FAILURE_FILENAME
    if failure_file.exists():
        try:
            failure_file.unlink()
        except OSError as exc:
            log(f"could not remove stale {failure_file}: {exc}", level=Level.ERROR)



# --- File output -----------------------------------------------------------

def write_text_config(content: str, output_path: Path) -> None:
    # Atomic: a client (Surge, mihomo) may read this file at any time, so a
    # run interrupted mid-write must never leave it truncated -- see
    # file_io.atomic_write_text().
    atomic_write_text(output_path, content)
    log(f"wrote {output_path}", level=Level.SUCCESS)


def write_singbox_config(doc: dict[str, Any], output_path: Path) -> None:
    atomic_write_text(output_path, json.dumps(doc, ensure_ascii=False, indent=2) + "\n")
    log(f"wrote {output_path}", level=Level.SUCCESS)


# ---------------------------------------------------------------------------
# One platform's merge + verification
# ---------------------------------------------------------------------------

class _VerificationFailed(Exception):
    """A merged config references something it never defines. Fatal: the
    run writes build_failure.txt and stops without writing that config or
    building any platform after it."""


@dataclass(frozen=True)
class _Inputs:
    """Where one assemble run reads from and writes to."""
    surge_template: Path
    singbox_template: Path
    mihomo_template: Path
    proxy_dir: Path
    rules_source_dir: Path
    surge_out: Path
    singbox_out: Path
    mihomo_out: Path
    cdn_base_url: str | None = None
    # What the rules stage published this run (its publish record), or None: with it, every rule-set URL a config
    # ships is checked against it (verify_urls.py).
    published: Published | None = None


def _verify_published_urls(inp: _Inputs, config: str, urls: list[str]) -> None:
    """The URL gate over what the rules stage pulled; nothing to check without its record."""
    if inp.published is None or inp.cdn_base_url is None:
        return
    log(f"verifying {config} rule-set URLs against the published files", level=Level.STEP)
    problems = check_urls(urls, inp.cdn_base_url, inp.published.files)
    if problems:
        raise _VerificationFailed(failure_message(config, problems))


def _assemble_surge(inp: _Inputs) -> str | None:
    """Merge, verify and write surge.conf. None when the template merge
    failed (nothing written); raises _VerificationFailed on a dangling
    policy reference."""
    log("building surge.conf (template + generated proxy/rules)", level=Level.STEP)
    content = build_surge_config(inp.surge_template, inp.proxy_dir / "surge.conf",
                                 inp.rules_source_dir, cdn_base_url=inp.cdn_base_url)
    if content is None:
        return None
    log("verifying surge.conf policy-group references", level=Level.STEP)
    duplicates = verify_surge_duplicate_policies(content)
    if duplicates:
        raise _VerificationFailed(
            f"surge.conf defines policy(ies) more than once: {', '.join(duplicates)} -- "
            "Surge silently shadows a duplicate with whichever definition it finds first")
    missing = verify_surge_policy_groups(content)
    content, missing_include_other_group = verify_surge_include_other_group(content)
    missing = missing + missing_include_other_group
    if missing:
        raise _VerificationFailed(
            f"surge.conf references undefined policy(ies): {', '.join(missing)} -- "
            "check for a typo, a renamed/removed special_groups entry, or one excluded via 'bridge'"
            + _PREFLIGHT_HINT)
    blank = verify_surge_blank_policies(content)
    if blank:
        raise _VerificationFailed(
            f"surge.conf has {len(blank)} [Rule] line(s) with an empty policy -- a rules.toml "
            f"block is missing its second-line #comment naming the policy group: "
            f"{'; '.join(blank)}" + _PREFLIGHT_HINT)
    _verify_published_urls(inp, "surge.conf", surge_urls(content))
    write_text_config(content, inp.surge_out)
    return content


def _assemble_singbox(inp: _Inputs) -> dict[str, Any] | None:
    """As _assemble_surge(), for singbox.json."""
    log("building singbox.json (template + generated proxy/rules)", level=Level.STEP)
    doc = build_singbox_config(inp.singbox_template, inp.proxy_dir / "singbox.json",
                               inp.rules_source_dir, cdn_base_url=inp.cdn_base_url)
    if doc is None:
        return None
    log("verifying singbox.json outbound references", level=Level.STEP)
    duplicates = verify_singbox_duplicate_tags(doc)
    if duplicates:
        raise _VerificationFailed(
            f"singbox.json defines outbound tag(s) more than once: {', '.join(duplicates)} -- "
            "sing-box silently shadows a duplicate with whichever definition it finds first")
    missing = verify_singbox_policy_groups(doc)
    if missing:
        raise _VerificationFailed(
            f"singbox.json references undefined outbound(s): {', '.join(missing)} -- "
            "check for a typo, a renamed/removed special_groups entry, or one excluded via 'bridge'"
            + _PREFLIGHT_HINT)
    blank = verify_singbox_blank_outbounds(doc)
    if blank:
        raise _VerificationFailed(
            f"singbox.json has {len(blank)} route rule(s) with an empty outbound -- a rules.toml "
            f"block is missing its second-line #comment naming the policy group: "
            f"{'; '.join(blank)}" + _PREFLIGHT_HINT)
    dangling = verify_singbox_references(doc)
    if dangling:
        raise _VerificationFailed(
            "singbox.json has dangling reference(s) sing-box only reports when a connection "
            "reaches them: " + "; ".join(dangling))
    _verify_published_urls(inp, "singbox.json", singbox_urls(doc))
    write_singbox_config(doc, inp.singbox_out)
    return doc


def _assemble_mihomo(inp: _Inputs) -> str | None:
    """As _assemble_surge(), for mihomo.yaml."""
    log("building mihomo.yaml (template + generated proxy/rules)", level=Level.STEP)
    content = build_mihomo_config(inp.mihomo_template, inp.proxy_dir / "mihomo.yaml",
                                  inp.rules_source_dir, cdn_base_url=inp.cdn_base_url)
    if content is None:
        return None
    log("verifying mihomo.yaml references", level=Level.STEP)
    problems = verify_mihomo_config(content)
    if problems:
        raise _VerificationFailed("mihomo.yaml is invalid: " + "; ".join(problems))
    _verify_published_urls(inp, "mihomo.yaml", mihomo_urls(content))
    write_text_config(content, inp.mihomo_out)
    return content


# platform -> (assembler, name of the merge function its failure message points at)
_ASSEMBLERS: dict[str, tuple[Callable[[_Inputs], Any], str]] = {
    SURGE: (_assemble_surge, "build_surge_config"),
    SINGBOX: (_assemble_singbox, "build_singbox_config"),
    MIHOMO: (_assemble_mihomo, "build_mihomo_config"),
}


def _join_names(names: list[str]) -> str:
    """'a', 'a and b', 'a, b and c'."""
    if len(names) <= 1:
        return "".join(names)
    return f"{', '.join(names[:-1])} and {names[-1]}"


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------

def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="proxy_tools.assemble",
        description="Merge generated/ output into the templates and write dist/.")
    parser.add_argument("--project-root", type=Path, default=ROOT_DIR)
    parser.add_argument("--surge-template", type=Path, default=None,
                        help="default: <project-root>/templates/surge.conf")
    parser.add_argument("--singbox-template", type=Path, default=None,
                        help="default: <project-root>/templates/singbox.json")
    parser.add_argument("--mihomo-template", type=Path, default=None,
                        help="default: <project-root>/templates/mihomo.yaml")
    parser.add_argument("--surge-out", type=Path, default=None,
                        help="default: <project-root>/dist/surge.conf")
    parser.add_argument("--singbox-out", type=Path, default=None,
                        help="default: <project-root>/dist/singbox.json")
    parser.add_argument("--mihomo-out", type=Path, default=None,
                        help="default: <project-root>/dist/mihomo.yaml")
    parser.add_argument("--proxy-dir", type=Path, default=None,
                        help="default: <project-root>/generated/proxy")
    parser.add_argument("--rules-dir", type=Path, default=None,
                        help="default: <project-root>/generated/rules -- the directory "
                             "the rules stage pulls the built snapshot into. Rules "
                             "aggregates are always read from here.")
    parser.add_argument("--subs-dir", type=Path, default=None,
                        help="default: <project-root>/generated/subscriptions "
                             "(subscription health check input)")
    parser.add_argument("--settings-path", type=Path, default=None,
                        help="default: <project-root>/config/settings.json")
    parser.add_argument("--dist-dir", type=Path, default=None,
                        help="default: <project-root>/dist")
    parser.add_argument("--cdn-base-url", default=None,
                        help="URL prefix for '{group_<file>}' template placeholders (and to "
                             "patch up any leftover '@main/' rule_set URL merged in from the "
                             "rules aggregate) -- same shape and same rules CDN repo as the "
                             "rules stage's own --cdn-base-url. Pass the exact value a "
                             "coordinating run (e.g. CI) already resolved there, so this run's "
                             "placeholders land on the identical tag rather than independently "
                             "re-resolving 'latest' and only coincidentally matching. Either "
                             "way, settings.json's 'rules_cdn_ref' alone decides the ref "
                             "actually used (cdn.resolve_cdn_base_url_ref()) -- 'main' forces "
                             "'@main' even over an explicit tag given here, and 'tag' keeps the "
                             "ref only if it is a real release tag. Omitted: falls back to "
                             "independent best-effort resolution, still driven by "
                             "'rules_cdn_ref' -- fine for a standalone local run. Omitted after a "
                             "publishing rules stage: the base of its publish.json record is "
                             "used, and every rule-set URL is checked against the files that run "
                             "published (verify_urls.py). Without a record either, the tag the rules "
                             "stage recorded for the rules directory (rules-sync.json) is the base.")
    parser.add_argument("--notify", action="store_true",
                        help="fire a macOS notification when the run finishes")
    add_platform_argument(parser)
    args = parser.parse_args(argv)
    platforms = resolve_platforms(parser, args)

    project_root = args.project_root.resolve()
    rules_source_dir = args.rules_dir or RULES_OUT_DIR
    subs_dir = args.subs_dir or SUBSCRIPTIONS_CACHE_DIR
    settings_path = args.settings_path or SETTINGS_CONFIG
    dist_dir = args.dist_dir or DIST_DIR
    # settings.json's 'rules_cdn_ref' always has the final say over the
    # ref every URL this run writes gets -- "main" or "tag" -- even when
    # args.cdn_base_url already carries an explicit tag (CI always passes
    # one here: the exact tag rules_build published this run under) -- see
    # resolve_cdn_base_url_ref()'s docstring.
    # The rules stage's record (rules/github.py) names the base its URLs get and the files the pulled snapshot holds; an explicit
    # --cdn-base-url still wins for the base.
    published = read_record(rules_source_dir)
    # Without a publish record, the snapshot the rules stage left in the directory names its own tag (sync_state.py):
    # the URLs written here point at the snapshot that was pulled, with no tag lookup of their own.
    held = read_state(rules_source_dir) if published is None else None
    base_url = args.cdn_base_url
    if base_url is None:
        base_url = published.cdn_base if published else (held.cdn_base if held else None)
    cdn_base_url = (resolve_cdn_base_url_ref(base_url, settings_path, RULES_FETCH_TIMEOUT_SECONDS)
                    if base_url is not None else None)
    inputs = _Inputs(
        surge_template=args.surge_template or SURGE_TEMPLATE,
        singbox_template=args.singbox_template or SINGBOX_TEMPLATE,
        mihomo_template=args.mihomo_template or MIHOMO_TEMPLATE,
        proxy_dir=args.proxy_dir or PROXY_OUT_DIR,
        rules_source_dir=rules_source_dir,
        surge_out=args.surge_out or (dist_dir / "surge.conf"),
        singbox_out=args.singbox_out or (dist_dir / "singbox.json"),
        mihomo_out=args.mihomo_out or (dist_dir / "mihomo.yaml"),
        cdn_base_url=cdn_base_url,
        published=published,
    )
    out_paths = {SURGE: inputs.surge_out, SINGBOX: inputs.singbox_out, MIHOMO: inputs.mihomo_out}

    log("build started", level=Level.STEP, phase=Phase.INIT)
    log(f"platforms: {describe(platforms)}", level=Level.INFO, phase=Phase.INIT)
    log(f"rules source: {rules_source_dir}", level=Level.INFO, phase=Phase.INIT)
    validate_all_configs(settings_path=settings_path)

    # Deliberately broad: the functions above are already best-effort, but
    # a genuinely unexpected crash should still leave a build_failure.txt
    # for CI's email step rather than a bare non-zero exit. dist_dir is
    # resolved before the try so it's available even on an early crash.
    try:
        # platform -> merged content (str for surge/mihomo, dict for
        # singbox); None when that platform's template merge failed.
        built: dict[str, Any] = {}
        with phase(Phase.WRITE) as write_phase:
            for platform in platforms:
                assembler, _merge_fn = _ASSEMBLERS[platform]
                try:
                    built[platform] = assembler(inputs)
                except _VerificationFailed as exc:
                    failure_msg = str(exc)
                    write_build_failure_file(dist_dir, failure_msg)
                    if args.notify:
                        notify_macos(Outcome.FAILURE, "assemble failed", failure_msg)
                    log(f"assemble aborted -- {failure_msg}", level=Level.FATAL)
                    return 1

            # Additive and best-effort: never marks the run failed, since
            # the outputs above don't depend on it.
            surge_content, singbox_doc = built.get(SURGE), built.get(SINGBOX)
            mihomo_content = built.get(MIHOMO)
            if surge_content is not None or singbox_doc is not None or mihomo_content is not None:
                binding = load_network_interface_binding(settings_path)
                if binding is not None:
                    log("applying network_interface_binding", level=Level.STEP)
                    direct_iface, proxy_iface = binding
                    singbox_filename, surge_filename, mihomo_filename = interface_binding_filenames(
                        direct_iface, proxy_iface)

                    if singbox_doc is not None:
                        bound_singbox = apply_singbox_interface_binding(
                            singbox_doc, direct_iface, proxy_iface)
                        write_singbox_config(bound_singbox, dist_dir / singbox_filename)

                    if surge_content is not None:
                        bound_surge = apply_surge_interface_binding(
                            surge_content, direct_iface, proxy_iface)
                        write_text_config(bound_surge, dist_dir / surge_filename)

                    if mihomo_content is not None:
                        bound_mihomo = apply_mihomo_interface_binding(
                            mihomo_content, direct_iface, proxy_iface)
                        write_text_config(bound_mihomo, dist_dir / mihomo_filename)

            ok_platforms = [p for p in platforms if built.get(p) is not None]
            write_phase.summarize(f"{len(ok_platforms)}/{len(platforms)} platform(s) built "
                                  f"({', '.join(ok_platforms) or 'none'})")

        # Reads the subscription cache directly and is unrelated to the
        # merge above, so it runs either way; its alerts ride along on
        # whichever notification fires below rather than firing a second
        # one. This stage never fetches, so fetch_summary is always None --
        # a "failed, no cache" subscription already showed up as an ERROR
        # from the fetch stage.
        health_alerts = health.check_and_notify_subscription_health(
            subs_dir, settings_path, dist_dir / "subscription_alert.txt")
        health_subtitle = None
        if health_alerts:
            health_subtitle = (health_alerts[0] if len(health_alerts) == 1
                               else f"{len(health_alerts)} subscription warnings")

        failed = [p for p in platforms if built[p] is None]
        if failed:
            failure_reasons = [
                f"- {out_paths[p].name}: template merge failed (see the "
                f"run's logs around \"{_ASSEMBLERS[p][1]}\" for the exact error)"
                for p in failed]
            write_build_failure_file(
                dist_dir,
                "assemble failed to produce one or more client configs:\n"
                + "\n".join(failure_reasons))

            log("build finished with errors", level=Level.ERROR)
            if args.notify:
                notify_macos(Outcome.FAILURE, "assemble failed",
                             f"{'/'.join(out_paths[p].name for p in failed)} merge failed -- see logs",
                             subtitle=health_subtitle)
            return 1

        # A run that reached a clean merge of every platform is the only
        # one that can say a prior failure file no longer reflects reality.
        if platforms == PLATFORMS:
            _clear_build_failure_file(dist_dir)

        title = "assemble finished" if not health_alerts else "assemble finished (with warnings)"
        log("build finished", level=Level.SUCCESS)
        if args.notify:
            notify_macos(Outcome.SUCCESS, title,
                         f"wrote {_join_names([out_paths[p].name for p in platforms])}",
                         subtitle=health_subtitle,
                         sound="Basso" if health_alerts else None)
        return 0

    except Exception as exc:  # noqa: BLE001 -- deliberately broad, see comment above
        log(f"assemble crashed with an unhandled exception: {exc}", level=Level.FATAL)
        write_build_failure_file(
            dist_dir,
            "assemble crashed with an unhandled exception:\n\n" + traceback.format_exc())
        if args.notify:
            notify_macos(Outcome.FAILURE, "assemble crashed", str(exc))
        return 1
