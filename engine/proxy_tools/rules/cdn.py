"""The rules CDN repo's URL scheme and the "rules_cdn_ref" setting.

Every URL a run writes that points at published rule-set files -- the
rules stage's aggregates, assemble's `{group_<file>}` placeholders, its
patched-up `@main/` rule_set URLs and its aggregate fallback fetches -- is
`<owner/repo base>@<ref>/...`, and so is the git ref a local run pulls its
snapshot from. Whether that ref is "main" or a release tag is decided by
settings.json's "rules_cdn_ref" and by nothing else, in exactly this module:

    resolve_cdn_base_url_ref()   a URL's ref (rules stage, assemble)
    expected_cdn_base_url()      the offline form of the first, for CI's gate

No other caller, flag or workflow step chooses between "main" and a tag. A
caller-supplied ref (--cdn-base-url) is only ever a candidate *tag value*:
CI creates the tag it is about to publish, so it is the one place that can
name it -- and it is honoured only in "tag" mode and only when it is a real
release tag (RELEASE_TAG_RE). Shared by the rules and assemble stages, which
is why this is not part of either one.
"""
from __future__ import annotations

import re
from pathlib import Path

from ..console import log, Level, Phase
from ..settings import load_settings_object
from .fetch_cache import FetchError
from .publish import resolve_latest_tag

CDN_REPO_BASE = "https://fastly.jsdelivr.net/gh/AnyGong/subnexus-tools-rules"

# The default for --cdn-base-url. Its "@main" is a placeholder meaning "no
# ref chosen yet" -- never a decision: every use of it goes through
# resolve_cdn_base_url_ref(), which replaces the ref according to
# 'rules_cdn_ref'.
CDN_BASE_URL_DEFAULT = f"{CDN_REPO_BASE}@main"

# Release tags are v<YYYYMMDD>_<HHMMSS><ms> (github.new_release_tag(), made by
# the repository's task; see also publish.resolve_latest_tag()).
RELEASE_TAG_RE = re.compile(r"^v\d{8}_\d{9}$")


def is_release_tag(ref: str) -> bool:
    return RELEASE_TAG_RE.fullmatch(ref) is not None


def parse_cdn_base_url(cdn_base_url: str):
    """Split a jsDelivr CDN base URL into (\"<owner>/<repo>\", \"<ref>\").
    The local snapshot pull needs only the bare owner/repo; the ref part is
    never used to decide what it pulls -- local_pull.py does that from
    'rules_cdn_ref'."""
    prefix, _, ref = cdn_base_url.rpartition("@")
    owner_repo = prefix.rsplit("/gh/", 1)[-1]
    return owner_repo, ref


def load_rules_cdn_ref_mode(path: Path) -> str:
    """Load settings.json's optional "rules_cdn_ref" -- the one setting
    that decides whether every ref this project uses on the rules CDN repo
    (remote rule-set/provider URLs written by a run, assemble's aggregate
    fetches, the snapshot a local run pulls) is pinned to a release tag or
    stays on the moving "main" branch.

        "tag"   (default) release tags: URLs are baked in with an
                immutable tag -- CI's own run tag, or else the latest
                published tag -- and a local pull fetches the latest tag.
        "main"  everything follows the "main" branch, which the release
                workflow updates every run right alongside that run's tag.
                URLs can change out from under a previously-built config.

    Best-effort, like load_singbox_rule_set_initial_path(): a missing
    file, a missing property, or an unparseable/malformed settings.json all
    fall back to "tag" -- with a WARNING for the unparseable/malformed
    cases (consistent with every other settings.json loader; see
    load_settings_object()). An unrecognized value also falls back to
    "tag", with a warning."""
    data = load_settings_object(path, ignoring="ignoring 'rules_cdn_ref' (defaulting to 'tag')",
                                phase=Phase.WRITE)
    mode = data.get("rules_cdn_ref", "tag") if data is not None else "tag"
    if mode not in ("tag", "main"):
        log(f"{path}: 'rules_cdn_ref' must be 'tag' or 'main', got {mode!r}; "
            f"defaulting to 'tag'", level=Level.WARNING, phase=Phase.WRITE)
        return "tag"
    return mode


def _offline_decision(prefix: str, ref: str, mode: str) -> str | None:
    """The part of the ref decision that needs no network: the final base
    URL, or None when "tag" mode still has to look up the latest tag.

        "main"  always "<prefix>@main" -- whatever ref arrived.
        "tag"   "<prefix>@<ref>" when `ref` is a real release tag (the
                caller already pinned this run's tag, e.g. CI); None for
                anything else -- "main", no ref, a branch, a stray label.
    """
    if mode == "main":
        return f"{prefix}@main"
    if is_release_tag(ref):
        return f"{prefix}@{ref}"
    return None


def resolve_cdn_base_url_ref(cdn_base_url: str, settings_path: Path, timeout: int,
                             *, phase: Phase = Phase.PUBLISH) -> str:
    """Return `cdn_base_url` with its ref decided by settings.json's
    'rules_cdn_ref' (load_rules_cdn_ref_mode()) -- the single choke point
    every cdn_base_url a run writes into dist/ or generated/rules/ passes
    through, CI and local runs alike.

        "main"  the ref becomes '@main', overriding whatever ref arrived
                (an explicit tag included). The rules CDN repo's main
                branch is updated every run (github.publish_rules()) right alongside that
                run's tag, so '@main' reflects this run's content too.
        "tag"   a ref that is a release tag (RELEASE_TAG_RE) is kept
                verbatim -- the caller (CI, or another stage of this same
                run) already pinned a real tag and re-resolving "latest"
                could only coincidentally match it. Any other ref -- 'main',
                none, a branch name -- is not a tag, so it is replaced by
                the latest published tag. A failed lookup logs a WARNING
                and falls back to '@main' rather than aborting, so the
                result is never anything but a release tag or 'main'.

    A `cdn_base_url` with no "@" at all -- no ref delimiter, e.g. a custom
    base with no ref convention -- is returned unchanged in either mode:
    there is no ref to decide."""
    prefix, sep, ref = cdn_base_url.rpartition("@")
    if not sep:
        return cdn_base_url

    mode = load_rules_cdn_ref_mode(settings_path)
    decided = _offline_decision(prefix, ref, mode)
    if decided is not None:
        if decided != cdn_base_url:
            log(f"rules_cdn_ref={mode} in {settings_path} -- overriding the ref "
                f"{ref!r} in {cdn_base_url!r}; using {decided.rpartition('@')[2]!r} instead",
                level=Level.INFO, phase=phase)
        return decided

    # mode == "tag" and `ref` is not a release tag
    owner_repo = prefix.rsplit("/gh/", 1)[-1]
    try:
        latest_tag = resolve_latest_tag(owner_repo, timeout)
    except FetchError as e:
        log(f"could not resolve latest remote tag for {cdn_base_url!r}: {e}; "
            f"falling back to '@main'", level=Level.WARNING, phase=phase)
        return f"{prefix}@main"
    resolved = f"{prefix}@{latest_tag}"
    log(f"resolved latest remote tag for rule-set URLs: {latest_tag} ({resolved})",
        level=Level.INFO, phase=phase)
    return resolved


def expected_cdn_base_url(cdn_base_url: str, settings_path: Path) -> str:
    """The offline counterpart of resolve_cdn_base_url_ref(), for CI's
    "Verify dist/ rule-set URL correctness" gate and README step: the base
    a run that was handed `cdn_base_url` (the run's own release tag)
    ends up writing, computed from the same load_rules_cdn_ref_mode() and
    _offline_decision() with no network. A base with no "@", or one "tag"
    mode would still have to look the latest tag up for, is returned
    unchanged."""
    prefix, sep, ref = cdn_base_url.rpartition("@")
    if not sep:
        return cdn_base_url
    decided = _offline_decision(prefix, ref, load_rules_cdn_ref_mode(settings_path))
    return decided if decided is not None else cdn_base_url


def make_ref_rewriter(cdn_base_url: str | None, settings_path: Path, timeout: int,
                      *, phase: Phase = Phase.PUBLISH):
    """A `rewrite(text) -> text` function that moves the ref of every rules
    CDN URL inside `text` onto the one 'rules_cdn_ref' selects -- for the
    rules aggregates assemble merges in (singbox.json, surge.conf,
    mihomo.yaml), whose URLs were baked in by whatever run or snapshot
    produced them, possibly under another setting (a pulled snapshot, an
    older CI run). The decided ref is exactly resolve_cdn_base_url_ref()'s
    for `cdn_base_url` (or the default base when None).

        "main"  every '@<release tag>/' URL of the rules repo -> '@main/'
        "tag"   every '@main/' URL -> '@<tag>/' (a tag already there is
                left alone: it is a real snapshot ref, not a stale choice)

    Only URLs of the same owner/repo are touched, and the (possibly
    network-backed) resolution happens once, and only if there is
    something to rewrite."""
    base = cdn_base_url or CDN_BASE_URL_DEFAULT
    owner_repo, _ = parse_cdn_base_url(base)
    stale = RELEASE_TAG_RE.pattern.strip("^$") if load_rules_cdn_ref_mode(settings_path) == "main" else "main"
    pattern = re.compile(re.escape(f"/gh/{owner_repo}@") + f"({stale})/")
    decided: list[str] = []

    def rewrite(text: str) -> str:
        if not text or not pattern.search(text):
            return text
        if not decided:
            resolved = resolve_cdn_base_url_ref(base, settings_path, timeout, phase=phase)
            decided.append(resolved.rpartition("@")[2])
        replacement = f"/gh/{owner_repo}@{decided[0]}/"
        return pattern.sub(lambda _m: replacement, text)

    return rewrite


def aggregate_url(filename: str, settings_path: Path, timeout: int) -> str:
    """The published URL of one aggregate (surge.conf, singbox.json,
    mihomo.yaml), at whichever ref 'rules_cdn_ref' selects: what assemble
    fetches, uncached, when the local rules directory doesn't exist. The
    aggregates stay flat at the published root. May do a tag lookup in
    "tag" mode, so call it only when the URL is actually going to be used."""
    base = resolve_cdn_base_url_ref(CDN_BASE_URL_DEFAULT, settings_path, timeout,
                                    phase=Phase.PUBLISH)
    return f"{base}/{filename}"
