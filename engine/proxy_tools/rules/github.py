"""Publishing the built rule-sets to the rules repository on GitHub, as the repository's own workflow does it
(`rules/task.py`), and the GitHub plumbing the app's side shares with it: the token, git, the publish record.

A publishing run builds every rule-set, copies the tree into a shallow checkout of the repository's main branch,
regenerates its README.md, commits and pushes, tags the commit with the run's release tag and checks that the published
URLs answer. The tag is computed once per run (`new_release_tag`) and every URL that run writes carries it, so a client
config and the rule-set snapshot it references are identifiable by one string.

Last, the build is recorded on main (`record_build`): `rules.sha256-tag/<rules.sha256>/<tag>.md`. The directory name is
the digest of the rules the tag was built from, so "were these rules built?" is whether that directory exists, and
the newest `<tag>.md` in it names the newest tag built from them. The marker comes after the tag is pushed, so a marker
never names a tag that is not there.

What the repository published is recorded in `publish.json` next to the rules directory (`record_path`). The app's rules
stage writes it after it pulls a snapshot, and the assemble stage reads it: the record's CDN base is the base its URLs
get, and its file list is what its URL gate (assemble/verify_urls.py) checks them against. The rules stage removes the
record at the start of every run, so a record never outlives the run that wrote it.

The token is `GITHUB_TOKEN` of the environment. It reaches git through the environment (`GIT_CONFIG_*`), never through
an argument, and every text that could carry it is scrubbed first.
"""
from __future__ import annotations

import base64
import concurrent.futures
import datetime
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from ..console import log, Level, Phase
from .cdn import CDN_REPO_BASE
from .rule_types import RULE_TYPES, rule_set_tag
from .rules_file import parse_rules_file, slugify_filename

TOKEN_ENV = "GITHUB_TOKEN"
RECORD_NAME = "publish.json"
BRANCH = "main"
COMMIT_MESSAGE = "chore: rebuild rules"
MARKER_COMMIT_MESSAGE = "chore: record the build of rules"
# The directory on main that says which rules were built: one directory per rules.sha256 value, one `<tag>.md` in it
# per build of those rules (the workflow also runs on a schedule, so there can be several).
BUILD_MARKER_DIR = "rules.sha256-tag"
# How long one git step (clone, push) may take: the checkout holds every published file.
PUBLISH_TIMEOUT_SECONDS = 300
GIT_NAME = "subnexus-tools"
GIT_EMAIL = "subnexus-tools@users.noreply.github.com"
# A push another writer got in front of (the app syncs the rules while the workflow publishes) is retried from a new
# checkout this many times.
PUSH_ATTEMPTS = 3

# The per-rule-set directories a publish replaces rather than merges, so a rule-set that no longer exists (a renamed
# or removed block, or one that lost a rule type) does not linger in the repository; earlier tags keep their own.
REPLACED_DIRS = ("surge", "singbox", "mihomo", "source", "custom")

# The manifest lists what a rule-set URL can point at. source/ (per-tag canonical JSON) and remote/ (raw per-source
# mirror) are never referenced by one, so the top level of the checkout leaves them out.
_MANIFEST_SUFFIXES = (".conf", ".json", ".srs", ".yaml", ".mrs")
_MANIFEST_SKIPPED = ("source", "remote", ".git")

# Files whose URL the reachability check asks for: the per-rule-set files and the custom mirror. The root aggregates
# are published but not checked.
_REACHABLE = re.compile(r"^(surge|singbox)/.+\.(conf|srs)$|^mihomo/.+\.(mrs|yaml)$|^custom/.+\.json$")

# A compressed rule file never stands alone: the file it was made from stays beside it under the same name. Per
# platform directory, the compressed suffix and the suffix of that file (build.write_outputs, formats.compile_to_mrs).
_UNCOMPRESSED_TWINS = {"singbox": (".srs", ".json"), "mihomo": (".mrs", ".yaml")}

_TAIPEI = datetime.timezone(datetime.timedelta(hours=8))
_AUTH_USER = "x-access-token"


class PublishError(Exception):
    """Publishing did not happen; the message says why and never holds the token."""


def is_push_rejected(exc: PublishError) -> bool:
    """Whether a failed push lost a race: the branch moved since the checkout, so a new checkout can succeed."""
    text = str(exc).lower()
    return "rejected" in text or "non-fast-forward" in text or "fetch first" in text


@dataclass(frozen=True)
class Published:
    """What the rules repository holds for one run: the CDN base the run's URLs get and the files a URL may name."""
    cdn_base: str
    files: tuple[str, ...]


# ---------------------------------------------------------------------------
# Token and tag
# ---------------------------------------------------------------------------

def get_token(env=None) -> str | None:
    """The token of the environment, or None when there is none (an empty value is none)."""
    value = (env if env is not None else os.environ).get(TOKEN_ENV, "").strip()
    return value or None


def _auth_header_value(token: str) -> str:
    return base64.b64encode(f"{_AUTH_USER}:{token}".encode("utf-8")).decode("ascii")


def secret_forms(token: str) -> tuple[str, ...]:
    """Every form of the token that could reach a text: itself and the encoded value git sends."""
    return (token, _auth_header_value(token))


def _scrub(text: str, token: str) -> str:
    for secret in secret_forms(token):
        text = text.replace(secret, "***")
    return text


def new_release_tag(now: datetime.datetime | None = None) -> str:
    """`v<YYYYMMDD>_<HHMMSS><ms>` in Taipei time (RELEASE_TAG_RE): fixed width and zero padded, so tag order is time
    order."""
    moment = (now or datetime.datetime.now(_TAIPEI)).astimezone(_TAIPEI)
    return "v" + moment.strftime("%Y%m%d_%H%M%S") + f"{moment.microsecond // 1000:03d}"


def cdn_prefix(owner_repo: str) -> str:
    """The CDN URL of a repository without its ref."""
    return CDN_REPO_BASE.rsplit("/gh/", 1)[0] + f"/gh/{owner_repo}"


def release_cdn_base(owner_repo: str, tag: str) -> str:
    return f"{cdn_prefix(owner_repo)}@{tag}"


# ---------------------------------------------------------------------------
# The record
# ---------------------------------------------------------------------------

def record_path(rules_dir: Path) -> Path:
    """Where the run's record lives: beside the rules directory (`generated/`), never inside it, since the rules
    directory is published as it is."""
    return rules_dir.parent / RECORD_NAME


def write_record(rules_dir: Path, published: Published) -> None:
    from ..file_io import atomic_write_text
    body = {"cdn_base": published.cdn_base, "files": list(published.files)}
    atomic_write_text(record_path(rules_dir), json.dumps(body, ensure_ascii=False, indent=2) + "\n")


def clear_record(rules_dir: Path) -> None:
    try:
        record_path(rules_dir).unlink(missing_ok=True)
    except OSError as exc:
        log(f"could not remove {record_path(rules_dir)}: {exc}", level=Level.WARNING, phase=Phase.PUBLISH)


def read_record(rules_dir: Path) -> Published | None:
    """The record of the last rules stage, or None when it left none or the file is unusable."""
    path = record_path(rules_dir)
    try:
        body = json.loads(path.read_text(encoding="utf-8"))
        base, files = body["cdn_base"], body["files"]
    except FileNotFoundError:
        return None
    except (OSError, ValueError, KeyError, TypeError) as exc:
        log(f"could not read {path}: {exc}; ignoring it", level=Level.WARNING, phase=Phase.PUBLISH)
        return None
    if not isinstance(base, str) or not isinstance(files, list) or not all(isinstance(f, str) for f in files):
        log(f"{path} is malformed; ignoring it", level=Level.WARNING, phase=Phase.PUBLISH)
        return None
    return Published(base, tuple(files))


def uncompressed_twin(name: str) -> str | None:
    """The file that must sit beside the published file `name` (a path under the rules root, `/`-separated): the
    uncompressed file of the same name for a .srs under singbox/ or a .mrs under mihomo/, None for any other file."""
    directory, _, base = name.partition("/")
    compressed, plain = _UNCOMPRESSED_TWINS.get(directory, ("", ""))
    if compressed and "/" not in base and base.endswith(compressed):
        return f"{directory}/{base[:-len(compressed)]}{plain}"
    return None


def missing_twins(files: tuple[str, ...]) -> list[str]:
    """The compressed files among `files` whose uncompressed twin is not among them."""
    present = set(files)
    return sorted(name for name in files if uncompressed_twin(name) not in present | {None})


def published_files(root: Path) -> tuple[str, ...]:
    """Relative paths of what a rule-set URL can name under `root`, sorted: the manifest."""
    names: list[str] = []
    for current, dirs, files in os.walk(root):
        here = Path(current)
        if here == root:
            dirs[:] = [d for d in dirs if d not in _MANIFEST_SKIPPED]
        for name in files:
            if name.startswith(".") or not name.endswith(_MANIFEST_SUFFIXES):
                continue
            names.append((here / name).relative_to(root).as_posix())
    return tuple(sorted(names))


# ---------------------------------------------------------------------------
# Access check
# ---------------------------------------------------------------------------

def check_access(owner_repo: str, token: str, timeout: int) -> None:
    """Fails before any build work when the token cannot push to the repository. A network failure of the check
    itself is only a warning: the push gives the verdict then."""
    request = urllib.request.Request(
        f"https://api.github.com/repos/{owner_repo}",
        headers={"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
                 "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "proxy-tools"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            body = json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        if exc.code == 401:
            raise PublishError("GitHub rejected the token (HTTP 401): it is wrong, expired or revoked") from None
        if exc.code in (403, 404):
            raise PublishError(f"the token cannot access {owner_repo} (HTTP {exc.code}): it needs write access to "
                               f"the repository's contents") from None
        log(f"could not check the token against {owner_repo}: HTTP {exc.code}; going on",
            level=Level.WARNING, phase=Phase.PUBLISH)
        return
    except (OSError, ValueError) as exc:
        log(f"could not check the token against {owner_repo}: {_scrub(str(exc), token)}; going on",
            level=Level.WARNING, phase=Phase.PUBLISH)
        return
    permissions = body.get("permissions") if isinstance(body, dict) else None
    if isinstance(permissions, dict) and permissions.get("push") is False:
        raise PublishError(f"the token can only read {owner_repo}: it needs write access to the repository's contents")
    log(f"the token can push to {owner_repo}", level=Level.INFO, phase=Phase.PUBLISH)


# ---------------------------------------------------------------------------
# Git
# ---------------------------------------------------------------------------

def git_env(token: str) -> dict[str, str]:
    """The environment git runs with: the token as an extra header for github.com through `GIT_CONFIG_*`, so it is in
    no argument list, and no prompt."""
    env = dict(os.environ)
    env.update({
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_CONFIG_COUNT": "1",
        "GIT_CONFIG_KEY_0": "http.https://github.com/.extraheader",
        "GIT_CONFIG_VALUE_0": f"AUTHORIZATION: basic {_auth_header_value(token)}",
    })
    return env


def run_git(args: list[str], *, cwd: Path, env: dict[str, str], token: str, timeout: int, step: str):
    try:
        result = subprocess.run(["git", *args], cwd=cwd, env=env, capture_output=True, text=True, timeout=timeout)
    except FileNotFoundError:
        raise PublishError("'git' was not found on PATH -- publishing needs it") from None
    except subprocess.TimeoutExpired:
        raise PublishError(f"timed out trying to {step}") from None
    if result.returncode != 0:
        detail = _scrub((result.stderr or result.stdout or "unknown git error").strip(), token)
        raise PublishError(f"failed to {step}: {detail}")
    return result


# ---------------------------------------------------------------------------
# README
# ---------------------------------------------------------------------------

def render_readme(rules_dir: Path, repo: Path, rules_file: Path, default_base: str, now: datetime.datetime | None = None) -> str:
    """The repository's README.md: every rule-set with its URLs per platform, the custom sources and the aggregates.
    Read back from the copied singbox.json, so it cannot drift from what was published."""
    try:
        rule_sets = json.loads((repo / "singbox.json").read_text(encoding="utf-8"))["route"]["rule_set"]
        base = rule_sets[0]["url"].rsplit("/", 2)[0]
    except (OSError, ValueError, KeyError, IndexError, TypeError):
        base = default_base
    updated = (now or datetime.datetime.now(_TAIPEI)).astimezone(_TAIPEI).strftime("%Y-%m-%d %H:%M")
    blocks = parse_rules_file(rules_file.read_text(encoding="utf-8"))

    lines = [f"# {CDN_REPO_BASE.rsplit('/', 1)[-1]}", "", f"Built by the repository's workflow. Last rebuilt: {updated} (UTC+8).", "",
             "## Rule-sets", ""]
    for block in blocks:
        name = slugify_filename(block.name)
        comment = block.outbound or "(no comment)"
        for rule_type in RULE_TYPES:
            base_name = rule_set_tag(name, rule_type)
            conf_name, srs_name, mrs_name = f"{base_name}.conf", f"{base_name}.srs", f"{base_name}.mrs"
            if not (rules_dir / "surge" / conf_name).exists():
                continue
            lines += [f"### {base_name}", f"- Comment: {comment}", f"- Updated: {updated}", "",
                      "#### surge", "```link", f"{base}/surge/{conf_name}", "```", ""]
            if (rules_dir / "singbox" / srs_name).exists():
                lines += ["#### singbox", "```link", f"{base}/singbox/{srs_name}", "```", ""]
            if (rules_dir / "mihomo" / mrs_name).exists():
                lines += ["#### mihomo", "```link", f"{base}/mihomo/{mrs_name}", "```", ""]

    custom_dir = repo / "custom"
    custom_files = sorted(p.name for p in custom_dir.iterdir() if p.is_file()) if custom_dir.is_dir() else []
    if custom_files:
        lines += ["## Custom sources", "",
                  "Hand-written rule definitions (`rules/custom/` of this repository), published "
                  "as-is -- not compiled, not merged into any rule-set above. Each has its own stable per-tag URL:",
                  ""]
        lines += [f"- `{name}`: `{base}/custom/{name}`" for name in custom_files]
        lines.append("")

    aggregates = [("surge.conf", "Surge"), ("singbox.json", "sing-box"), ("mihomo.yaml", "mihomo")]
    present = [(f, label) for f, label in aggregates if (repo / f).exists()]
    if present:
        lines += ["## Aggregate configs", ""]
        lines += [f"- {label}: `{base}/{f}`" for f, label in present]
        lines.append("")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Publish
# ---------------------------------------------------------------------------

def _copy_tree(rules_dir: Path, repo: Path) -> None:
    """The generated tree over the checkout: the per-rule-set directories replaced, the rest merged. Hidden files
    (Finder's .DS_Store, the scratch directory) and half-written `.part` files stay out."""
    skip = shutil.ignore_patterns(".*", "*.part")
    for name in REPLACED_DIRS:
        shutil.rmtree(repo / name, ignore_errors=True)
    for source in sorted(rules_dir.iterdir()):
        if source.name.startswith(".") or source.name.endswith(".part"):
            continue
        if source.is_dir():
            shutil.copytree(source, repo / source.name, dirs_exist_ok=True, ignore=skip)
        else:
            shutil.copyfile(source, repo / source.name)


def publish_rules(*, rules_dir: Path, rules_file: Path, owner_repo: str, tag: str, token: str, timeout: int,
                  repo_url: str | None = None, now: datetime.datetime | None = None) -> tuple[Published, bool]:
    """Publishes `rules_dir` to the repository under `tag`. Returns what was published and whether the branch got a
    commit (a run with nothing new still tags, because the configs it writes already name the tag). A push that the
    app's own sync got in front of is retried from a new checkout."""
    for attempt in range(1, PUSH_ATTEMPTS + 1):
        try:
            return _publish_once(rules_dir=rules_dir, rules_file=rules_file, owner_repo=owner_repo, tag=tag,
                                 token=token, timeout=timeout, repo_url=repo_url, now=now)
        except PublishError as exc:
            if attempt == PUSH_ATTEMPTS or not is_push_rejected(exc):
                raise
            log(f"the push lost a race ({attempt}/{PUSH_ATTEMPTS}); publishing again from a new checkout",
                level=Level.NOTE, phase=Phase.PUBLISH)
    raise AssertionError("unreachable")


def _publish_once(*, rules_dir: Path, rules_file: Path, owner_repo: str, tag: str, token: str, timeout: int,
                  repo_url: str | None, now: datetime.datetime | None) -> tuple[Published, bool]:
    url = repo_url or f"https://github.com/{owner_repo}.git"
    env = git_env(token)
    with tempfile.TemporaryDirectory(prefix="rules-publish-") as scratch:
        work = Path(scratch)
        repo = work / "repo"

        def git(*args: str, step: str, cwd: Path = repo):
            return run_git(list(args), cwd=cwd, env=env, token=token, timeout=timeout, step=step)

        log(f"cloning {owner_repo} ({BRANCH})", level=Level.INFO, phase=Phase.PUBLISH)
        git("clone", "--quiet", "--depth", "1", "--branch", BRANCH, url, str(repo),
            step=f"clone {owner_repo}", cwd=work)
        _copy_tree(rules_dir, repo)
        default_base = release_cdn_base(owner_repo, tag)
        (repo / "README.md").write_text(render_readme(rules_dir, repo, rules_file, default_base, now), encoding="utf-8")

        git("add", "-A", step="stage the rule files")
        status = subprocess.run(["git", "diff", "--cached", "--quiet"], cwd=repo, env=env).returncode
        if status not in (0, 1):
            raise PublishError(f"failed to compare the rule files with {owner_repo} (git exit code {status})")
        unchanged = status == 0
        if unchanged:
            log("no changes to publish", level=Level.INFO, phase=Phase.PUBLISH)
        else:
            git("-c", f"user.name={GIT_NAME}", "-c", f"user.email={GIT_EMAIL}", "commit", "--quiet",
                "-m", COMMIT_MESSAGE, step="commit the rule files")
            git("push", "--quiet", "origin", f"HEAD:{BRANCH}", step=f"push to {owner_repo}")
            log(f"pushed the rule files to {owner_repo}", level=Level.SUCCESS, phase=Phase.PUBLISH)
        # Tagged even when nothing changed: the generated configs already reference this tag.
        git("tag", tag, step=f"tag {tag}")
        git("push", "--quiet", "origin", tag, step=f"push the tag {tag}")
        log(f"tagged {owner_repo} {tag}", level=Level.SUCCESS, phase=Phase.PUBLISH)
        files = published_files(rules_dir)
    return Published(release_cdn_base(owner_repo, tag), files), not unchanged


# ---------------------------------------------------------------------------
# Build marker
# ---------------------------------------------------------------------------

def build_marker_path(digest: str, tag: str) -> str:
    """Where the repository records that `tag` was built from the rules whose rules.sha256 is `digest`."""
    return f"{BUILD_MARKER_DIR}/{digest}/{tag}.md"


def render_build_marker(digest: str, tag: str, run_url: str = "", now: datetime.datetime | None = None) -> str:
    """The text of a marker: what was built, when, and by which run."""
    built = (now or datetime.datetime.now(_TAIPEI)).astimezone(_TAIPEI).strftime("%Y-%m-%d %H:%M:%S")
    lines = [f"# {tag}", "", f"- rules.sha256: `{digest}`", f"- built: {built} (UTC+8)"]
    if run_url:
        lines.append(f"- run: {run_url}")
    return "\n".join(lines) + "\n"


def run_url_from_env(env=None) -> str:
    """The address of the workflow run this process is part of, or "" outside one."""
    env = os.environ if env is None else env
    server, repo, run = (env.get(name, "").strip() for name in ("GITHUB_SERVER_URL", "GITHUB_REPOSITORY", "GITHUB_RUN_ID"))
    return f"{server}/{repo}/actions/runs/{run}" if server and repo and run else ""


def record_build(*, owner_repo: str, digest: str, tag: str, token: str, timeout: int, run_url: str = "",
                 repo_url: str | None = None, now: datetime.datetime | None = None) -> bool:
    """Writes the marker of a finished build to the repository's main branch, once the rule-sets and their tag are
    published: a marker on main therefore always names a tag that exists. Returns whether a commit was pushed (False
    when the marker was there already). A push the app's sync got in front of is retried from a new checkout."""
    for attempt in range(1, PUSH_ATTEMPTS + 1):
        try:
            return _record_build_once(owner_repo=owner_repo, digest=digest, tag=tag, token=token, timeout=timeout,
                                      run_url=run_url, repo_url=repo_url, now=now)
        except PublishError as exc:
            if attempt == PUSH_ATTEMPTS or not is_push_rejected(exc):
                raise
            log(f"the push lost a race ({attempt}/{PUSH_ATTEMPTS}); recording the build again from a new checkout",
                level=Level.NOTE, phase=Phase.PUBLISH)
    raise AssertionError("unreachable")


def _record_build_once(*, owner_repo: str, digest: str, tag: str, token: str, timeout: int, run_url: str,
                       repo_url: str | None, now: datetime.datetime | None) -> bool:
    url = repo_url or f"https://github.com/{owner_repo}.git"
    env = git_env(token)
    with tempfile.TemporaryDirectory(prefix="rules-marker-") as scratch:
        work = Path(scratch)
        repo = work / "repo"

        def git(*args: str, step: str, cwd: Path = repo):
            return run_git(list(args), cwd=cwd, env=env, token=token, timeout=timeout, step=step)

        git("clone", "--quiet", "--depth", "1", "--branch", BRANCH, url, str(repo),
            step=f"clone {owner_repo}", cwd=work)
        marker = repo / build_marker_path(digest, tag)
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.write_text(render_build_marker(digest, tag, run_url, now), encoding="utf-8")
        git("add", "-A", step="stage the build marker")
        status = subprocess.run(["git", "diff", "--cached", "--quiet"], cwd=repo, env=env).returncode
        if status not in (0, 1):
            raise PublishError(f"failed to compare the build marker with {owner_repo} (git exit code {status})")
        if status == 0:
            return False
        git("-c", f"user.name={GIT_NAME}", "-c", f"user.email={GIT_EMAIL}", "commit", "--quiet",
            "-m", MARKER_COMMIT_MESSAGE, step="commit the build marker")
        git("push", "--quiet", "origin", f"HEAD:{BRANCH}", step=f"push to {owner_repo}")
    log(f"recorded the build of {tag} ({BUILD_MARKER_DIR}/{digest[:12]}...)", level=Level.SUCCESS, phase=Phase.PUBLISH)
    return True


# ---------------------------------------------------------------------------
# Reachability
# ---------------------------------------------------------------------------

def _probe(url: str) -> bool:
    try:
        with urllib.request.urlopen(url, timeout=15) as response:
            response.read(1)
        return True
    except (OSError, ValueError):
        return False


def check_reachability(cdn_base: str, files: tuple[str, ...], *, attempts: int = 12, wait: float = 10,
                       workers: int = 8, probe: Callable[[str], bool] = _probe,
                       sleep: Callable[[float], None] = time.sleep) -> list[str]:
    """Best effort, never a gate: the push already confirmed each file exists, so a CDN that has not picked one up
    yet is a network condition outside this build's control. Returns the files still unreachable, each logged as a
    warning."""
    twins = {uncompressed_twin(f) for f in files}    # published beside the compressed files, never named by a URL
    wanted = [f for f in files if _REACHABLE.match(f) and f not in twins]
    if not wanted:
        log("no published surge/, singbox/, mihomo/ or custom/ files to check", level=Level.WARNING, phase=Phase.PUBLISH)
        return []

    def reachable(name: str) -> bool:
        for attempt in range(attempts):
            if probe(f"{cdn_base}/{name}"):
                return True
            if attempt + 1 < attempts:
                sleep(wait)
        return False

    pool = concurrent.futures.ThreadPoolExecutor(max_workers=workers)
    try:
        results = list(pool.map(reachable, wanted))
    finally:
        pool.shutdown(wait=False, cancel_futures=True)
    missing = [name for name, ok in zip(wanted, results) if not ok]
    for name in missing:
        log(f"{cdn_base}/{name} is not reachable via the CDN yet", level=Level.WARNING, phase=Phase.PUBLISH)
    log(f"checked {len(wanted)} published file(s) for CDN reachability; {len(missing)} not reachable yet",
        level=Level.INFO, phase=Phase.PUBLISH)
    return missing
