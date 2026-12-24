"""Keeping the rules repository in step with the workspace, and waiting for it to build what it was given.

The rules are not built on this machine. The repository (cdn.CDN_REPO_BASE) holds the rule-set inputs and the
workflow that turns them into the published rule-sets (task.py); this module is the app's side of that arrangement.

`sync_repository` mirrors what the repository needs into a checkout of its main branch and pushes one commit:

    rules/                   the workspace's rules/ (rules.toml and custom/), replaced as a whole, so a file removed
                             here is removed there
    config/settings.json     only the special groups' names and emoji: the display names the aggregates bake into
                             every outbound (route_output.resolve_block_outbound), which the build cannot know
                             without them
    engine/proxy_tools/      this package, so the workflow that builds the rules and the app that reads them are one
                             version of one code base
    .github/workflows/       the workflow itself (the repository kit shipped beside this package)

Everything else in the repository, the published rule-sets above all, is left as the workflow wrote it. A sync that
changes nothing pushes nothing.

`built_tag` and `wait_for_build` are the other half. The push starts the workflow (its `paths` filter lists exactly what
the sync writes); the rules the workspace holds are built when the repository's main branch has the directory
`rules.sha256-tag/<digest>/` (github.record_build), `digest` being what route_output.rules_digest makes of the
workspace's inputs. The `<tag>.md` files in it name the tags built from those rules; the newest is the one to use. The
wait polls for the directory and watches the workflow's run, so a build that failed ends the wait at once instead of at
its limit.

`build_if_needed` is the same arrangement started by hand, and asks the repository only for what it has not done: rules
it built already are the answer (`built_tag`); a build that is going on, started by a push or by hand, is waited for;
only then does `build_repository` ask GitHub to run the workflow on main (`workflow_dispatch`) and watch that run until
it ends. The repository builds what it holds, whatever the workspace holds now; a build of rules that were not synced
yet is a build of the rules before them.
"""
from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from ..console import log, Level, Phase
from ..proxy.groups_config import load_special_groups
from .cdn import is_release_tag
from .github import (BRANCH, BUILD_MARKER_DIR, GIT_EMAIL, GIT_NAME, PUSH_ATTEMPTS, PublishError, git_env,
                     is_push_rejected, run_git)

# The package the repository's engine is a copy of, and the kit shipped beside it (Resources/repo).
PACKAGE_DIR = Path(__file__).resolve().parents[1]
KIT_DIR = PACKAGE_DIR.parents[1] / "repo"

COMMIT_MESSAGE = "chore: sync rules from SubNexus"
WORKFLOW_FILE = "rules.yml"
# Where the kit's files and the engine land in the repository.
WORKFLOW_PATH = Path(".github") / "workflows" / WORKFLOW_FILE
ENGINE_DIR = Path("engine") / "proxy_tools"
SETTINGS_PATH = Path("config") / "settings.json"
RULES_PATH = Path("rules")

# How long a build may take from the push to the published tag, how often it is looked at, and how long the wait
# tolerates that the repository shows no run (a push takes a moment to start one) or a finished run whose tag is not
# visible yet.
BUILD_WAIT_SECONDS = 20 * 60
POLL_SECONDS = 10
RUN_GRACE_SECONDS = 90
# How often a build that is going on is said to be going on (a change of its state is said at once).
PROGRESS_SECONDS = 60

_API = "https://api.github.com"
_API_VERSION = "2022-11-28"
_USER_AGENT = "subnexus"


@dataclass(frozen=True)
class SyncResult:
    """`commit` is the repository's main after the sync; `changed` says whether the sync itself pushed it."""
    commit: str
    changed: bool


@dataclass(frozen=True)
class Run:
    """One run of the repository's workflow, as the API describes it (`id` is 0 where it was not asked for)."""
    status: str
    conclusion: str | None
    url: str
    sha: str
    id: int = 0


# ---------------------------------------------------------------------------
# What is synced
# ---------------------------------------------------------------------------

def reduced_settings(settings_path: Path) -> str:
    """The text of the repository's config/settings.json: the special groups, each with its emoji and nothing else.

    The names are all the build reads from settings (groups_config.resolve_outbound_display_names), and a group
    without an emoji still counts: its raw name is part of what the rules digest covers. Anything else in the
    workspace's settings (interface binding, the sing-box initial path, the CDN ref) concerns this machine only."""
    groups = {}
    for name, spec in load_special_groups(settings_path).items():
        emoji = spec.get("emoji") if isinstance(spec, dict) else None
        groups[name] = {"emoji": emoji} if isinstance(emoji, str) and emoji.strip() else {}
    return json.dumps({"special_groups": groups}, ensure_ascii=False, indent=2) + "\n"


def _replace_tree(source: Path, dest: Path, *, skip: tuple[str, ...]) -> None:
    """`dest` becomes a copy of `source`. Hidden files (Finder's .DS_Store), half-written `.part` files and what `skip`
    names stay out."""
    shutil.rmtree(dest, ignore_errors=True)
    shutil.copytree(source, dest, ignore=shutil.ignore_patterns(".*", "*.part", *skip))


def _apply(repo: Path, *, rules_dir: Path, settings_path: Path, engine_dir: Path, kit_dir: Path) -> None:
    """Writes everything the repository takes from the workspace and the app into the checkout."""
    if not rules_dir.is_dir():
        raise PublishError(f"there is no rules folder to sync: {rules_dir}")
    workflow = kit_dir / WORKFLOW_PATH
    if not workflow.is_file() or not engine_dir.is_dir():
        raise PublishError("the app's copy of the rules repository's workflow is missing -- reinstall the app")
    _replace_tree(rules_dir, repo / RULES_PATH, skip=())
    _replace_tree(engine_dir, repo / ENGINE_DIR, skip=("__pycache__", "*.pyc"))
    (repo / WORKFLOW_PATH).parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(workflow, repo / WORKFLOW_PATH)
    (repo / SETTINGS_PATH).parent.mkdir(parents=True, exist_ok=True)
    (repo / SETTINGS_PATH).write_text(reduced_settings(settings_path), encoding="utf-8")


# ---------------------------------------------------------------------------
# Sync
# ---------------------------------------------------------------------------

def sync_repository(*, rules_dir: Path, settings_path: Path, engine_dir: Path, kit_dir: Path, owner_repo: str,
                    token: str, timeout: int, repo_url: str | None = None) -> SyncResult:
    """Brings the repository's main branch in step with the workspace. A push that another writer got in front of
    (the workflow publishing its own commit) is retried from a new checkout."""
    for attempt in range(1, PUSH_ATTEMPTS + 1):
        try:
            return _sync_once(rules_dir=rules_dir, settings_path=settings_path, engine_dir=engine_dir,
                              kit_dir=kit_dir, owner_repo=owner_repo, token=token, timeout=timeout,
                              repo_url=repo_url)
        except PublishError as exc:
            if attempt == PUSH_ATTEMPTS or not is_push_rejected(exc):
                raise
            log(f"the push lost a race ({attempt}/{PUSH_ATTEMPTS}); syncing again from a new checkout",
                level=Level.NOTE, phase=Phase.PUBLISH)
    raise AssertionError("unreachable")


def _sync_once(*, rules_dir: Path, settings_path: Path, engine_dir: Path, kit_dir: Path, owner_repo: str,
               token: str, timeout: int, repo_url: str | None) -> SyncResult:
    url = repo_url or f"https://github.com/{owner_repo}.git"
    env = git_env(token)
    with tempfile.TemporaryDirectory(prefix="rules-sync-") as scratch:
        work = Path(scratch)
        repo = work / "repo"

        def git(*args: str, step: str, cwd: Path = repo):
            return run_git(list(args), cwd=cwd, env=env, token=token, timeout=timeout, step=step)

        log(f"cloning {owner_repo} ({BRANCH})", level=Level.INFO, phase=Phase.PUBLISH)
        git("clone", "--quiet", "--depth", "1", "--branch", BRANCH, url, str(repo),
            step=f"clone {owner_repo}", cwd=work)
        _apply(repo, rules_dir=rules_dir, settings_path=settings_path, engine_dir=engine_dir, kit_dir=kit_dir)

        git("add", "-A", step="stage the rule files")
        status = subprocess.run(["git", "diff", "--cached", "--quiet"], cwd=repo, env=env).returncode
        if status not in (0, 1):
            raise PublishError(f"failed to compare the rule files with {owner_repo} (git exit code {status})")
        changed = status == 1
        if changed:
            git("-c", f"user.name={GIT_NAME}", "-c", f"user.email={GIT_EMAIL}", "commit", "--quiet",
                "-m", COMMIT_MESSAGE, step="commit the rule files")
            git("push", "--quiet", "origin", f"HEAD:{BRANCH}", step=f"push to {owner_repo}")
            log(f"synced the rules to {owner_repo}", level=Level.SUCCESS, phase=Phase.PUBLISH)
        else:
            log(f"{owner_repo} already holds these rules -- nothing to sync", level=Level.INFO, phase=Phase.PUBLISH)
        commit = git("rev-parse", "HEAD", step="read the commit").stdout.strip()
    return SyncResult(commit, changed)


# ---------------------------------------------------------------------------
# GitHub API
# ---------------------------------------------------------------------------

Http = Callable[[str, dict, int], "tuple[int, str]"]


def _http_get(url: str, headers: dict, timeout: int) -> tuple[int, str]:
    """(status, body) of a GET. An HTTP error is its status; a network failure raises OSError."""
    request = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.status, response.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")


HttpPost = Callable[[str, dict, bytes, int], "tuple[int, str]"]


def _http_post(url: str, headers: dict, body: bytes, timeout: int) -> tuple[int, str]:
    """(status, body) of a POST. An HTTP error is its status; a network failure raises OSError."""
    request = urllib.request.Request(url, data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.status, response.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")


def _headers(token: str | None) -> dict:
    """The request headers; without a token the call is anonymous (enough to read a public repository)."""
    headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": _API_VERSION,
               "User-Agent": _USER_AGENT}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def built_tags(owner_repo: str, digest: str, token: str | None, timeout: int, *, http: Http = _http_get) -> list[str]:
    """The tags the repository built from the rules whose rules.sha256 is `digest`, newest first: the `<tag>.md` files
    in the directory `rules.sha256-tag/<digest>` of its main branch. Empty when the directory does not exist, which
    is to say these rules were never built. Raises PublishError when the repository cannot be asked."""
    url = (f"{_API}/repos/{owner_repo}/contents/{BUILD_MARKER_DIR}/{urllib.parse.quote(digest, safe='')}"
           f"?ref={BRANCH}")
    try:
        status, body = http(url, _headers(token), timeout)
    except OSError as exc:
        raise PublishError(f"cannot reach GitHub to ask whether {owner_repo} built these rules: {exc}")
    if status == 404:
        return []
    if status != 200:
        raise PublishError(f"GitHub answered {status} when asked whether {owner_repo} built these rules")
    try:
        entries = json.loads(body)
    except ValueError:
        raise PublishError(f"GitHub's answer about the build of these rules in {owner_repo} cannot be read")
    names = [str(entry.get("name", "")) for entry in entries if isinstance(entry, dict)] \
        if isinstance(entries, list) else []
    return sorted((name[:-3] for name in names if name.endswith(".md") and is_release_tag(name[:-3])), reverse=True)


def built_tag(owner_repo: str, digest: str, token: str | None, timeout: int, *, http: Http = _http_get) -> str | None:
    """The newest tag the repository built from the rules whose rules.sha256 is `digest`, or None when it never built
    them. Raises PublishError when the repository cannot be asked."""
    tags = built_tags(owner_repo, digest, token, timeout, http=http)
    return tags[0] if tags else None


def latest_run(owner_repo: str, token: str | None, timeout: int, *, head_sha: str | None = None,
               http: Http = _http_get) -> Run | None:
    """The newest run of the repository's workflow, of the commit `head_sha` when one is given; None when there is
    none (or the API cannot be read now)."""
    query = "per_page=1" + (f"&head_sha={urllib.parse.quote(head_sha, safe='')}" if head_sha else "")
    url = f"{_API}/repos/{owner_repo}/actions/workflows/{WORKFLOW_FILE}/runs?{query}"
    try:
        status, body = http(url, _headers(token), timeout)
        runs = json.loads(body)["workflow_runs"] if status == 200 else []
        item = runs[0]
        return Run(str(item["status"]), item.get("conclusion"), str(item.get("html_url", "")),
                   str(item.get("head_sha", "")), int(item.get("id", 0)))
    except (OSError, ValueError, KeyError, IndexError, TypeError):
        return None


# ---------------------------------------------------------------------------
# Wait
# ---------------------------------------------------------------------------

def wait_for_build(owner_repo: str, token: str | None, digest: str, *, synced: SyncResult, timeout: int,
                   wait_seconds: float = BUILD_WAIT_SECONDS, poll_seconds: float = POLL_SECONDS,
                   run_grace: float = RUN_GRACE_SECONDS, http: Http = _http_get,
                   sleep: Callable[[float], None] = time.sleep,
                   clock: Callable[[], float] = time.monotonic) -> str:
    """The newest tag built from `digest`, the digest of the workspace's inputs, once there is one. Raises
    PublishError when the build failed, never started, or did not finish in `wait_seconds`.

    A sync that pushed is judged by the run of the pushed commit; one that pushed nothing by the newest run there is
    (the previous push's build may still be going, or may have failed)."""
    started = clock()
    finished_at: float | None = None
    last_run: Run | None = None
    last_error: PublishError | None = None
    while True:
        try:
            tag = built_tag(owner_repo, digest, token, timeout, http=http)
        except PublishError as exc:     # a failed question is asked again; the last one is told if time runs out
            tag, last_error = None, exc
        if tag is not None:
            return tag

        run = latest_run(owner_repo, token, timeout, head_sha=synced.commit if synced.changed else None, http=http)
        last_run = run or last_run
        elapsed = clock() - started
        if run is not None and run.status == "completed":
            if run.conclusion != "success":
                raise PublishError(f"the repository's build did not succeed ({run.conclusion or 'no result'}): "
                                   f"{run.url or owner_repo}")
            finished_at = finished_at if finished_at is not None else elapsed
            if elapsed - finished_at > run_grace:
                raise PublishError(f"the repository's build finished, but did not record a build of the current "
                                   f"rules: {run.url or owner_repo}")
        elif run is None and elapsed > run_grace:
            raise PublishError(f"no build is running in {owner_repo} and none built the current rules -- check "
                               f"that GitHub Actions is enabled for it and that the workflow {WORKFLOW_FILE} is there")
        if elapsed >= wait_seconds:
            where = f": {last_run.url}" if last_run and last_run.url else ""
            why = f" ({last_error})" if last_error is not None else ""
            raise PublishError(f"{owner_repo} did not build the current rules within {int(wait_seconds // 60)} "
                               f"minutes{where}{why}")
        log("waiting for the repository to build the rules"
            + (f" ({run.status})" if run is not None else ""), level=Level.INFO, phase=Phase.PUBLISH)
        sleep(poll_seconds)


# ---------------------------------------------------------------------------
# Build by hand
# ---------------------------------------------------------------------------

def manual_runs(owner_repo: str, token: str | None, timeout: int, *, http: Http = _http_get) -> list[Run]:
    """The newest runs of the repository's workflow that were started by hand (`workflow_dispatch`) on main, newest
    first. Raises PublishError when the repository cannot be asked."""
    url = (f"{_API}/repos/{owner_repo}/actions/workflows/{WORKFLOW_FILE}/runs"
           f"?event=workflow_dispatch&branch={BRANCH}&per_page=10")
    try:
        status, body = http(url, _headers(token), timeout)
    except OSError as exc:
        raise PublishError(f"cannot reach GitHub to read the builds of {owner_repo}: {exc}")
    if status != 200:
        raise PublishError(f"GitHub answered {status} when asked for the builds of {owner_repo}")
    try:
        return [Run(str(item["status"]), item.get("conclusion"), str(item.get("html_url", "")),
                    str(item.get("head_sha", "")), int(item["id"]))
                for item in json.loads(body)["workflow_runs"]]
    except (ValueError, KeyError, TypeError):
        raise PublishError(f"GitHub's answer about the builds of {owner_repo} cannot be read")


def dispatch_build(owner_repo: str, token: str, timeout: int, *, post: HttpPost = _http_post) -> None:
    """Asks GitHub to run the repository's workflow on main. Raises PublishError, in words the person can act on,
    when GitHub does not start it."""
    url = f"{_API}/repos/{owner_repo}/actions/workflows/{WORKFLOW_FILE}/dispatches"
    headers = dict(_headers(token), **{"Content-Type": "application/json"})
    try:
        status, _ = post(url, headers, json.dumps({"ref": BRANCH}).encode("utf-8"), timeout)
    except OSError as exc:
        raise PublishError(f"cannot reach GitHub to start the build in {owner_repo}: {exc}")
    if status == 204:
        return
    if status == 401:
        raise PublishError("GitHub rejected the token (HTTP 401): it is wrong, expired or revoked")
    if status in (403, 404):
        raise PublishError(f"the token cannot start the build in {owner_repo} (HTTP {status}): it needs write access "
                           f"to the repository's Actions, and the workflow {WORKFLOW_FILE} must be on {BRANCH} -- "
                           f"sync the rules first if it is not")
    if status == 422:
        raise PublishError(f"{owner_repo} does not take a build started by hand (HTTP 422): its workflow "
                           f"{WORKFLOW_FILE} has no workflow_dispatch trigger -- sync the rules to update it")
    raise PublishError(f"GitHub answered {status} when asked to start the build in {owner_repo}")


def run_by_id(owner_repo: str, run_id: int, token: str | None, timeout: int, *, http: Http = _http_get) -> Run:
    """One run of the repository's workflow, as it stands now. Raises PublishError when it cannot be read."""
    url = f"{_API}/repos/{owner_repo}/actions/runs/{run_id}"
    try:
        status, body = http(url, _headers(token), timeout)
    except OSError as exc:
        raise PublishError(f"cannot reach GitHub to read the build of {owner_repo}: {exc}")
    if status != 200:
        raise PublishError(f"GitHub answered {status} when asked for the build of {owner_repo}")
    try:
        item = json.loads(body)
        return Run(str(item["status"]), item.get("conclusion"), str(item.get("html_url", "")),
                   str(item.get("head_sha", "")), int(item["id"]))
    except (ValueError, KeyError, TypeError):
        raise PublishError(f"GitHub's answer about the build of {owner_repo} cannot be read")


def running_build(owner_repo: str, token: str | None, timeout: int, *, http: Http = _http_get) -> Run | None:
    """The repository's newest run of the workflow when it has not ended: a build that was asked for already, by a
    push or by hand. None when the newest run ended, there is none, or the API cannot be read now."""
    run = latest_run(owner_repo, token, timeout, http=http)
    return run if run is not None and run.id and run.status != "completed" else None


def _first_run(owner_repo: str, token: str | None, timeout: int, known: set, *, http: Http, run_grace: float,
               poll_seconds: float, sleep: Callable[[float], None], clock: Callable[[], float],
               started: float) -> Run:
    """The run the request started: the oldest run started by hand that was not there before it (the API answers a
    dispatch with no run to follow). Raises PublishError when none shows within `run_grace`."""
    last_error: PublishError | None = None
    while True:
        try:
            fresh = [item for item in manual_runs(owner_repo, token, timeout, http=http) if item.id not in known]
            if fresh:
                return fresh[-1]
            last_error = None
        except PublishError as exc:     # a failed question is asked again; the last one is told if time runs out
            last_error = exc
        if clock() - started > run_grace:
            if last_error is not None:
                raise PublishError(f"cannot tell whether {owner_repo} started the build: {last_error}")
            raise PublishError(f"{owner_repo} did not start a build after it was asked to -- check that GitHub "
                               f"Actions is enabled for it")
        sleep(poll_seconds)


def _follow(owner_repo: str, token: str | None, timeout: int, run: Run, *, http: Http, wait_seconds: float,
            poll_seconds: float, progress_seconds: float, sleep: Callable[[float], None],
            clock: Callable[[], float], started: float) -> Run:
    """Watches `run` until it ends and returns it when it went well. Its state is said when it changes and every
    `progress_seconds` while it goes on. Raises PublishError when it did not succeed or did not end in `wait_seconds`."""
    said: str | None = None
    said_at = started
    last_error: PublishError | None = None
    while True:
        try:
            run = run_by_id(owner_repo, run.id, token, timeout, http=http)
            last_error = None
        except PublishError as exc:     # a failed question is asked again; the last one is told if time runs out
            last_error = exc
        elapsed = clock() - started
        state = run.status.replace("_", " ")
        if last_error is None and run.status != said:
            log(f"the build is {state}: {run.url or owner_repo}", level=Level.INFO, phase=Phase.PUBLISH)
            said, said_at = run.status, clock()
        elif last_error is None and run.status != "completed" and clock() - said_at >= progress_seconds:
            log(f"the build is still {state} ({int(elapsed)} s)", level=Level.INFO, phase=Phase.PUBLISH)
            said_at = clock()
        if last_error is None and run.status == "completed":
            if run.conclusion != "success":
                raise PublishError(f"the repository's build did not succeed ({run.conclusion or 'no result'}): "
                                   f"{run.url or owner_repo}")
            log(f"{owner_repo} built the rules", level=Level.SUCCESS, phase=Phase.PUBLISH)
            return run
        if elapsed >= wait_seconds:
            where = f": {run.url}" if run.url else ""
            why = f" ({last_error})" if last_error is not None else ""
            raise PublishError(f"{owner_repo} did not finish the build within {int(wait_seconds // 60)} minutes"
                               f"{where}{why}")
        sleep(poll_seconds)


def build_repository(owner_repo: str, token: str, timeout: int, *, http: Http = _http_get,
                     post: HttpPost = _http_post, wait_seconds: float = BUILD_WAIT_SECONDS,
                     poll_seconds: float = POLL_SECONDS, run_grace: float = RUN_GRACE_SECONDS,
                     progress_seconds: float = PROGRESS_SECONDS,
                     sleep: Callable[[float], None] = time.sleep,
                     clock: Callable[[], float] = time.monotonic) -> Run:
    """Has the repository build now, unless a build is going on already (then that one is waited for, not asked for
    again), and returns the run once it ended well. Raises PublishError when GitHub does not start the build, the run
    did not succeed, or it did not end in `wait_seconds`.

    A run that was asked for is told from the runs started by hand before the request: the oldest one that was not
    there before is this build."""
    started = clock()
    run = running_build(owner_repo, token, timeout, http=http)
    if run is not None:
        log(f"{owner_repo} is already building the rules: waiting for that build, not asking for another",
            level=Level.INFO, phase=Phase.PUBLISH)
    else:
        known = {item.id for item in manual_runs(owner_repo, token, timeout, http=http)}
        dispatch_build(owner_repo, token, timeout, post=post)
        log(f"asked {owner_repo} to build the rules", level=Level.INFO, phase=Phase.PUBLISH)
        run = _first_run(owner_repo, token, timeout, known, http=http, run_grace=run_grace,
                         poll_seconds=poll_seconds, sleep=sleep, clock=clock, started=started)
    return _follow(owner_repo, token, timeout, run, http=http, wait_seconds=wait_seconds,
                   poll_seconds=poll_seconds, progress_seconds=progress_seconds, sleep=sleep, clock=clock,
                   started=started)


# How many of the tags a repository built from rules are told when it is asked about them.
TAGS_SHOWN = 5


def build_if_needed(owner_repo: str, digest: str, token: str, timeout: int, *, http: Http = _http_get,
                    **kwargs) -> tuple[str | None, Run | None]:
    """Has the repository build the rules whose rules.sha256 is `digest`, asking it for nothing it has done already.
    The repository is always asked which tags it built from them, whatever was known before. Returns (tag, None), the
    newest tag, when the repository built these rules before, and (None, run) when a build ended well. Raises
    PublishError as `built_tags` and `build_repository` do."""
    tags = built_tags(owner_repo, digest, token, timeout, http=http)
    if tags:
        older = f" and {len(tags) - TAGS_SHOWN} older" if len(tags) > TAGS_SHOWN else ""
        shown = ", ".join(tags[:TAGS_SHOWN]) + older
        log(f"{owner_repo} built these rules already; newest tag first: {shown} -- no build is needed",
            level=Level.SUCCESS, phase=Phase.PUBLISH)
        return tags[0], None
    return None, build_repository(owner_repo, token, timeout, http=http, **kwargs)
