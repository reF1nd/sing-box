#!/usr/bin/env python3
"""Prepare verification plan, incremental scope, client flags, and per-commit shards for fork-verify.yml."""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import math
import os
import re
import subprocess
import sys
import zipfile
from typing import Any

WORKFLOW_PATH = ".github/workflows/fork-verify.yml"
CI_SCRIPTS_PREFIX = ".github/scripts/"
PLAN_ARTIFACT_NAME = "fork-verify-plan"

EXPECTED_CLIENT_URLS = {
    "testing": {
        "clients/android": "https://github.com/reF1nd/sing-box-for-android.git",
        "clients/desktop": "https://github.com/reF1nd/sing-box-for-desktop.git",
        "clients/windows": "https://github.com/reF1nd/sing-box-for-windows.git",
    },
    "stable": {
        "clients/android": "https://github.com/reF1nd/sing-box-for-android.git",
        "clients/desktop": "https://github.com/reF1nd/sing-box-for-desktop.git",
    },
}

UPSTREAM_CLIENT_URLS = {
    "clients/apple": "https://github.com/SagerNet/sing-box-for-apple.git",
    "clients/android": "https://github.com/SagerNet/sing-box-for-android.git",
    "clients/desktop": "https://github.com/SagerNet/sing-box-for-desktop.git",
    "clients/windows": "https://github.com/SagerNet/sing-box-for-windows.git",
}

MOD_OR_TAG_FILES = {
    "go.mod",
    "go.sum",
    "test/go.mod",
    "test/go.sum",
    "release/LDFLAGS",
}

SHARED_CORE_PREFIXES = (
    "adapter/",
    "option/",
    "constant/",
    "common/",
    "route/",
    "dns/",
)

SHARED_CORE_FILES = {"box.go", "box_ebpf.go", "box_ebpf_stub.go"}


def git_run(repo: str, *args: str, check: bool = True) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        ["git", "--no-optional-locks", "-C", repo, *args],
        capture_output=True,
        check=check,
    )


def git_text(repo: str, *args: str) -> str:
    return git_run(repo, *args).stdout.decode("utf-8", errors="replace").strip()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_semver(v: str) -> tuple[int, ...]:
    nums = [int(x) for x in re.findall(r"\d+", v)]
    return tuple(nums)


def is_mod_or_tag_path(path: str) -> bool:
    return path in MOD_OR_TAG_FILES or path.startswith("release/DEFAULT_BUILD_TAGS")


def is_go_relevant_path(path: str) -> bool:
    if is_mod_or_tag_path(path):
        return True
    if path.startswith("common/windivert/assets/"):
        return True
    return path.endswith((".go", ".s", ".c", ".h"))


def is_own_ci_path(path: str) -> bool:
    return path == WORKFLOW_PATH or path.startswith(CI_SCRIPTS_PREFIX)


def detect_channel(ref_name: str) -> str:
    if ref_name == "reF1nd-testing-next":
        return "testing"
    if ref_name == "reF1nd-stable-next":
        return "stable"
    raise RuntimeError(f"Unsupported branch for fork-verify: {ref_name!r}")


def detect_first_and_base(repo: str, head_sha: str) -> tuple[str, str]:
    out = git_text(
        repo,
        "log",
        "--first-parent",
        "--reverse",
        "--diff-filter=A",
        "--format=%H",
        head_sha,
        "--",
        WORKFLOW_PATH,
    )
    adders = [line.strip() for line in out.splitlines() if line.strip()]
    if len(adders) != 1:
        raise RuntimeError(
            f"Expected exactly 1 commit adding {WORKFLOW_PATH} on first-parent history, found {len(adders)}: {adders}"
        )
    first_sha = adders[0]
    parents = git_text(repo, "rev-list", "--parents", "-n", "1", first_sha).split()[1:]
    if len(parents) != 1:
        raise RuntimeError(f"Commit {first_sha} adding {WORKFLOW_PATH} must have exactly 1 parent, got {parents}")
    base_sha = parents[0]
    # Confirm base_sha does not contain WORKFLOW_PATH
    has_wf_at_base = git_run(repo, "cat-file", "-e", f"{base_sha}:{WORKFLOW_PATH}", check=False).returncode == 0
    if has_wf_at_base:
        raise RuntimeError(f"Base commit {base_sha} unexpectedly contains {WORKFLOW_PATH}")
    # Confirm linear fork history (no merges in base_sha..head_sha)
    merges = git_text(repo, "rev-list", "--merges", f"{base_sha}..{head_sha}")
    if merges:
        raise RuntimeError(f"Unexpected merge commits in {base_sha}..{head_sha}: {merges}")
    return first_sha, base_sha


def read_blob_text(repo: str, commit: str, path: str) -> str | None:
    proc = git_run(repo, "show", f"{commit}:{path}", check=False)
    if proc.returncode != 0:
        return None
    return proc.stdout.decode("utf-8", errors="replace")


def detect_go_version(repo: str, head_sha: str) -> tuple[str, dict[str, str]]:
    sources: dict[str, str] = {}
    ebpf_wf = read_blob_text(repo, head_sha, ".github/workflows/ebpf-verifier.yml")
    if ebpf_wf:
        vers = sorted(set(re.findall(r"go-version:\s*['\"]?(\d+\.\d+\.\d+)['\"]?", ebpf_wf)))
        if len(vers) == 1:
            sources["ebpf-verifier.yml"] = vers[0]
        elif len(vers) > 1:
            raise RuntimeError(f"Multiple go-version entries in ebpf-verifier.yml: {vers}")

    build_wf = read_blob_text(repo, head_sha, ".github/workflows/build.yml")
    if build_wf:
        vers = sorted(set(re.findall(r"go-version:\s*['\"]?(\d+\.\d+\.\d+)['\"]?", build_wf)))
        if len(vers) == 1:
            sources["build.yml"] = vers[0]
        elif len(vers) > 1:
            # Prefer exact Go versions appearing in calculate_version / build jobs if others exist
            raise RuntimeError(f"Multiple exact go-version entries in build.yml: {vers}")

    gomod = read_blob_text(repo, head_sha, "go.mod")
    if not gomod:
        raise RuntimeError("Missing go.mod at HEAD")
    m_go = re.search(r"^go\s+(\d+\.\d+(?:\.\d+)?)\s*$", gomod, re.MULTILINE)
    if not m_go:
        raise RuntimeError("Cannot parse `go` directive in go.mod")
    gomod_min = m_go.group(1)

    unique = sorted(set(sources.values()))
    if len(unique) == 0:
        raise RuntimeError(
            f"Cannot determine exact Go toolchain version from ebpf-verifier.yml or build.yml (go.mod requires >= {gomod_min})"
        )
    if len(unique) > 1:
        raise RuntimeError(f"Conflicting exact Go versions across workflow sources: {sources}")
    chosen = unique[0]
    if parse_semver(chosen) < parse_semver(gomod_min):
        raise RuntimeError(f"Detected Go version {chosen} is older than go.mod minimum {gomod_min}")
    sources["go.mod_min"] = gomod_min
    return chosen, sources


def read_gitmodules(repo: str, commit: str) -> tuple[dict[str, str], dict[str, str]]:
    proc = git_run(repo, "config", "--blob", f"{commit}:.gitmodules", "--list", check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"Failed to read .gitmodules at {commit}")
    urls: dict[str, str] = {}
    paths: dict[str, str] = {}
    for line in proc.stdout.decode("utf-8", errors="replace").splitlines():
        m_url = re.match(r"^submodule\.([^=]+)\.url=(.+)$", line)
        if m_url:
            urls[m_url.group(1).strip()] = m_url.group(2).strip()
            continue
        m_path = re.match(r"^submodule\.([^=]+)\.path=(.+)$", line)
        if m_path:
            paths[m_path.group(1).strip()] = m_path.group(2).strip()
    return urls, paths


def read_client_gitlinks(repo: str, commit: str) -> dict[str, str]:
    tree_out = git_text(repo, "ls-tree", commit, "clients/")
    gitlinks: dict[str, str] = {}
    for line in tree_out.splitlines():
        meta, path = line.split("\t", 1)
        mode, obj_type, sha = meta.split()
        if mode != "160000" or obj_type != "commit":
            raise RuntimeError(f"Unexpected entry under clients/ at {commit}: {line}")
        gitlinks[path] = sha
    return gitlinks


def inspect_clients_and_bump(
    repo: str, head_sha: str, first_sha: str, base_sha: str, channel: str
) -> dict[str, Any]:
    urls, paths = read_gitmodules(repo, head_sha)
    gitlinks = read_client_gitlinks(repo, head_sha)
    base_urls, base_paths = read_gitmodules(repo, base_sha)
    base_gitlinks = read_client_gitlinks(repo, base_sha)

    # Validate submodule names & path fields match base_sha exactly (cannot drop Apple or alter path).
    if set(urls.keys()) != set(base_urls.keys()) or paths != base_paths:
        raise RuntimeError(
            f".gitmodules submodule entries/paths diverged from base {base_sha[:12]}: "
            f"head_keys={sorted(urls)} base_keys={sorted(base_urls)} head_paths={paths} base_paths={base_paths}"
        )
    for name, p in paths.items():
        if p != name:
            raise RuntimeError(f"Submodule {name!r} has mismatched path {p!r}")

    expected_fork = EXPECTED_CLIENT_URLS[channel]
    if "clients/apple" in base_urls:
        if urls.get("clients/apple") != UPSTREAM_CLIENT_URLS["clients/apple"]:
            raise RuntimeError(
                f"clients/apple URL must stay upstream ({UPSTREAM_CLIENT_URLS['clients/apple']}), got {urls.get('clients/apple')}"
            )
        if gitlinks.get("clients/apple") != base_gitlinks.get("clients/apple"):
            raise RuntimeError(
                f"clients/apple gitlink must match base {base_gitlinks.get('clients/apple')}, got {gitlinks.get('clients/apple')}"
            )
    if channel == "stable" and ("clients/windows" in urls or "clients/windows" in gitlinks):
        raise RuntimeError("stable channel unexpectedly contains clients/windows")

    fork_matches = 0
    upstream_matches = 0
    for path, fork_url in expected_fork.items():
        actual_url = urls.get(path)
        if path not in gitlinks:
            raise RuntimeError(f"Missing gitlink for {path} at {head_sha}")
        if actual_url == fork_url:
            fork_matches += 1
        elif actual_url == UPSTREAM_CLIENT_URLS[path]:
            upstream_matches += 1
        else:
            raise RuntimeError(
                f"Invalid submodule URL for {path}: got {actual_url!r}, expected fork {fork_url!r} or upstream {UPSTREAM_CLIENT_URLS[path]!r}"
            )

    if fork_matches == len(expected_fork):
        clients_mode = "fork"
    elif upstream_matches == len(expected_fork):
        clients_mode = "upstream"
    else:
        raise RuntimeError(
            f"Mixed/incomplete fork client URLs in .gitmodules (fork={fork_matches}, upstream={upstream_matches}, urls={urls})"
        )

    head_subject = git_text(repo, "log", "-1", "--format=%s", head_sha)
    head_paths = [
        p for p in git_text(repo, "diff-tree", "--no-commit-id", "--name-only", "-r", "-m", "--first-parent", head_sha).splitlines()
        if p.strip()
    ]
    allowed_bump_paths = {".gitmodules", *expected_fork.keys()}

    has_bump_commit = False
    if head_sha != first_sha and head_subject == "Bump version":
        extra_paths = sorted(set(head_paths) - allowed_bump_paths)
        if extra_paths:
            raise RuntimeError(
                f"Top 'Bump version' commit {head_sha} touches disallowed paths: {extra_paths}"
            )
        if not head_paths:
            raise RuntimeError(f"Top 'Bump version' commit {head_sha} is empty")
        if clients_mode != "fork":
            raise RuntimeError(
                f"Top 'Bump version' commit {head_sha} exists, but .gitmodules does not point to fork clients"
            )
        has_bump_commit = True
    elif clients_mode == "fork":
        raise RuntimeError(
            f".gitmodules points to fork clients at {head_sha}, but top commit is {head_subject!r} instead of 'Bump version'"
        )

    core_tip = git_text(repo, "rev-parse", f"{head_sha}^") if has_bump_commit else head_sha

    # Ensure core_tip leaves .gitmodules and all clients/* gitlinks untouched relative to base_sha
    # (prevents duplicate stacked Bump version commits or accidental core edits to clients/*).
    core_diff_sub = git_text(repo, "diff", "--name-only", base_sha, core_tip, "--", ".gitmodules", "clients/")
    if core_diff_sub:
        raise RuntimeError(
            f"Core history {base_sha[:12]}..{core_tip[:12]} unexpectedly modifies submodule metadata/pointers: {core_diff_sub.splitlines()}"
        )

    return {
        "clients_mode": clients_mode,
        "has_bump_commit": has_bump_commit,
        "core_tip": core_tip,
        "sfa_sha": gitlinks["clients/android"] if clients_mode == "fork" else "",
        "sfd_sha": gitlinks["clients/desktop"] if clients_mode == "fork" else "",
        "sfw_sha": gitlinks.get("clients/windows", "") if (clients_mode == "fork" and channel == "testing") else "",
        "apple_sha": gitlinks.get("clients/apple", ""),
        "urls": urls,
    }


def compute_core_tree_hash(repo: str, commit: str) -> str:
    raw = git_run(repo, "ls-tree", "-z", commit).stdout
    entries = []
    for rec in raw.split(b"\x00"):
        if not rec:
            continue
        meta, name = rec.split(b"\t", 1)
        if name == b".github":
            continue
        entries.append(rec)
    entries.sort()
    return sha256_bytes(b"\x00".join(entries))


def compute_core_patch_hash(repo: str, commit: str) -> str:
    proc = git_run(
        repo,
        "diff",
        "--no-ext-diff",
        "--no-textconv",
        "--no-renames",
        "--full-index",
        "--binary",
        f"{commit}^",
        commit,
        "--",
        ".",
        ":(exclude).github/**",
    )
    return sha256_bytes(proc.stdout)


def compute_ci_blobs(repo: str, commit: str) -> dict[str, str]:
    blobs: dict[str, str] = {}
    out = git_text(repo, "ls-tree", "-r", commit, ".github/")
    for line in out.splitlines():
        meta, path = line.split("\t", 1)
        _, _, sha = meta.split()
        if is_own_ci_path(path):
            blobs[path] = sha
    return dict(sorted(blobs.items()))


def collect_core_commits(repo: str, base_sha: str, core_tip: str) -> list[dict[str, Any]]:
    revs = [r for r in git_text(repo, "rev-list", "--reverse", f"{base_sha}..{core_tip}").splitlines() if r]
    commits: list[dict[str, Any]] = []
    for c in revs:
        subject = git_text(repo, "log", "-1", "--format=%s", c)
        changed = [
            p
            for p in git_text(repo, "diff-tree", "--no-commit-id", "--name-only", "-r", "-m", "--first-parent", c).splitlines()
            if p.strip()
        ]
        non_ci_paths = [p for p in changed if not is_own_ci_path(p)]
        ci_paths = [p for p in changed if is_own_ci_path(p)]
        commits.append(
            {
                "sha": c,
                "subject": subject,
                "core_tree": compute_core_tree_hash(repo, c),
                "patch": compute_core_patch_hash(repo, c),
                "changed_paths": changed,
                "non_ci_paths": non_ci_paths,
                "ci_paths": ci_paths,
                "is_go_relevant": any(is_go_relevant_path(p) for p in non_ci_paths),
                "is_mod_or_tags": any(is_mod_or_tag_path(p) for p in non_ci_paths),
            }
        )
    return commits


def load_previous_plan_from_github(
    repository: str, branch: str, before_sha: str
) -> tuple[dict[str, Any] | None, str]:
    if not before_sha or set(before_sha) == {"0"}:
        return None, "no before_sha (initial push)"
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    if not token:
        return None, "no GH_TOKEN available to query prior runs"
    env = os.environ.copy()
    env["GH_TOKEN"] = token
    proc = subprocess.run(
        [
            "gh",
            "api",
            f"repos/{repository}/actions/runs?branch={branch}&event=push&status=success&per_page=20",
        ],
        capture_output=True,
        text=True,
        env=env,
    )
    if proc.returncode != 0:
        return None, f"gh api runs query failed: {proc.stderr.strip()}"
    data = json.loads(proc.stdout)
    runs = [
        r
        for r in data.get("workflow_runs", [])
        if r.get("path") == WORKFLOW_PATH and r.get("conclusion") == "success"
    ]
    matched = [r for r in runs if r.get("head_sha") == before_sha]
    if not matched:
        return None, f"no successful {WORKFLOW_PATH} run found for before_sha={before_sha[:12]}"
    run = matched[0]
    run_id = run["id"]
    art_proc = subprocess.run(
        ["gh", "api", f"repos/{repository}/actions/runs/{run_id}/artifacts"],
        capture_output=True,
        text=True,
        env=env,
    )
    if art_proc.returncode != 0:
        return None, f"failed listing artifacts for run {run_id}"
    arts = [
        a
        for a in json.loads(art_proc.stdout).get("artifacts", [])
        if a.get("name") == PLAN_ARTIFACT_NAME and not a.get("expired")
    ]
    if not arts:
        return None, f"run {run_id} has no non-expired {PLAN_ARTIFACT_NAME} artifact"
    art_id = arts[0]["id"]
    dl_proc = subprocess.run(
        ["gh", "api", f"repos/{repository}/actions/artifacts/{art_id}/zip"],
        capture_output=True,
        env=env,
    )
    if dl_proc.returncode != 0:
        return None, f"failed downloading artifact {art_id} from run {run_id}"
    with zipfile.ZipFile(io.BytesIO(dl_proc.stdout)) as zf:
        names = [n for n in zf.namelist() if n.endswith("plan.json")]
        if not names:
            return None, f"artifact {art_id} missing plan.json"
        plan = json.loads(zf.read(names[0]).decode("utf-8"))
    return plan, f"loaded verified plan from successful run {run_id} ({before_sha[:12]})"


def validate_prev_plan(
    prev: dict[str, Any] | None,
    repository: str,
    branch: str,
    channel: str,
    before_sha: str,
    go_version: str,
) -> tuple[bool, str]:
    if not prev:
        return False, "no previous plan"
    if prev.get("schema_version") != 1:
        return False, f"incompatible prev plan schema_version={prev.get('schema_version')}"
    if prev.get("repository") != repository or prev.get("branch") != branch or prev.get("channel") != channel:
        return False, "prev plan repository/branch/channel mismatch"
    if before_sha and prev.get("head_sha") != before_sha:
        return False, f"prev plan head_sha={prev.get('head_sha')} != before_sha={before_sha}"
    if prev.get("go_version") != go_version:
        return False, f"Go version changed ({prev.get('go_version')} -> {go_version})"
    if not isinstance(prev.get("core_commits"), list):
        return False, "prev plan missing core_commits"
    return True, "trusted"


def pkg_dir_of(path: str) -> str | None:
    if not is_go_relevant_path(path):
        return None
    if path.startswith("test/"):
        return "test"
    if "/" not in path:
        return "."
    return os.path.dirname(path)


def is_shared_core_change(path: str) -> bool:
    return is_mod_or_tag_path(path) or path in SHARED_CORE_FILES or path.startswith(SHARED_CORE_PREFIXES)


def select_ci_sample_commits(core_commits: list[dict[str, Any]]) -> list[str]:
    go_commits = [c for c in core_commits if c["is_go_relevant"]]
    if not go_commits:
        return []
    picks: list[str] = []
    # Pick 1 mod/tag commit (if any), 1 ordinary Go commit, and the latest Go commit (core tip).
    mod_c = next((c["sha"] for c in go_commits if c["is_mod_or_tags"]), None)
    plain_c = next((c["sha"] for c in go_commits if not c["is_mod_or_tags"]), None)
    last_c = go_commits[-1]["sha"]
    for sha in (mod_c, plain_c, last_c):
        if sha and sha not in picks:
            picks.append(sha)
    order = {c["sha"]: idx for idx, c in enumerate(core_commits)}
    picks.sort(key=lambda s: order[s])
    return picks


def build_shards(commits: list[str], target_per_shard: int = 12, max_shards: int = 8) -> tuple[list[dict[str, Any]], dict[str, list[str]]]:
    if not commits:
        return [], {}
    shard_count = min(max_shards, math.ceil(len(commits) / target_per_shard))
    shard_size = math.ceil(len(commits) / shard_count)
    matrix_entries: list[dict[str, Any]] = []
    shard_map: dict[str, list[str]] = {}
    for i in range(shard_count):
        chunk = commits[i * shard_size : (i + 1) * shard_size]
        if not chunk:
            continue
        shard_id = f"{len(matrix_entries) + 1:02d}"
        matrix_entries.append({"shard": shard_id, "count": len(chunk)})
        shard_map[shard_id] = chunk
    return matrix_entries, shard_map


def decide_plan(
    repo: str,
    repository: str,
    branch: str,
    head_sha: str,
    before_sha: str,
    prev_plan: dict[str, Any] | None,
    prev_note: str,
) -> dict[str, Any]:
    channel = detect_channel(branch)
    first_sha, base_sha = detect_first_and_base(repo, head_sha)
    go_version, go_sources = detect_go_version(repo, head_sha)
    client_info = inspect_clients_and_bump(repo, head_sha, first_sha, base_sha, channel)
    core_tip = client_info["core_tip"]
    core_commits = collect_core_commits(repo, base_sha, core_tip)
    ci_blobs = compute_ci_blobs(repo, head_sha)
    use_sing_ffi = (
        read_blob_text(repo, head_sha, "experimental/libbox/ffi.json") is not None
        and read_blob_text(repo, head_sha, "cmd/internal/build_libbox/main.go") is None
    )
    has_ebpf = bool(git_text(repo, "ls-tree", head_sha, "protocol/ebpf"))

    valid_prev, valid_reason = validate_prev_plan(prev_plan, repository, branch, channel, before_sha, go_version)
    if not valid_prev:
        prev_plan = None
        trust_note = f"{prev_note} -> fallback full ({valid_reason})"
    else:
        trust_note = prev_note

    has_fork_clients = client_info["clients_mode"] == "fork"
    all_go_commits = [c["sha"] for c in core_commits if c["is_go_relevant"]]

    # Default flags
    run_static = False
    run_percommit = False
    run_macos = False
    run_windows = False
    run_linux = False
    run_sfa = False
    run_sfd = False
    run_sfw = False
    sfa_commits_mode = "tip"
    selected_commits: list[str] = []
    reasons: list[str] = []

    if prev_plan is None:
        change_kind = "initial_or_untrusted"
        run_static = True
        run_percommit = bool(all_go_commits)
        selected_commits = list(all_go_commits)
        run_macos = True
        run_windows = True
        run_linux = True
        if has_fork_clients:
            run_sfa = True
            run_sfd = True
            run_sfw = channel == "testing"
            sfa_commits_mode = "series"
        reasons.append(trust_note)
    elif prev_plan.get("base_sha") != base_sha:
        change_kind = "upstream_sync"
        run_static = True
        run_percommit = bool(all_go_commits)
        selected_commits = list(all_go_commits)
        run_macos = True
        run_windows = True
        run_linux = True
        if has_fork_clients:
            run_sfa = True
            run_sfd = True
            run_sfw = channel == "testing"
            sfa_commits_mode = "series"
        reasons.append(f"base_sha changed: {prev_plan.get('base_sha', '')[:12]} -> {base_sha[:12]}")
    else:
        prev_commits: list[dict[str, Any]] = prev_plan["core_commits"]
        prev_seq = [(c["core_tree"], c["patch"]) for c in prev_commits]
        curr_seq = [(c["core_tree"], c["patch"]) for c in core_commits]
        prev_ci_blobs: dict[str, str] = prev_plan.get("ci_blobs", {})
        changed_ci_files = sorted(
            k for k in set(prev_ci_blobs) | set(ci_blobs) if prev_ci_blobs.get(k) != ci_blobs.get(k)
        )
        prev_clients = prev_plan.get("clients", {})
        prev_sfa = prev_clients.get("sfa_sha", "")
        prev_sfd = prev_clients.get("sfd_sha", "")
        prev_sfw = prev_clients.get("sfw_sha", "")
        prev_core_verified = bool(prev_plan.get("core_verified", False))

        if prev_seq == curr_seq:
            # Core non-CI history is 100% identical commit-by-commit!
            if not prev_core_verified:
                # Defensive: previous successful run didn't verify core? Run full core.
                change_kind = "core_unverified_prev"
                run_static = True
                run_percommit = bool(all_go_commits)
                selected_commits = list(all_go_commits)
                run_macos = True
                run_windows = True
                run_linux = True
                reasons.append("previous plan did not mark core_verified=true")
            elif changed_ci_files:
                change_kind = "ci_only"
                reasons.append(f"only CI files changed: {', '.join(changed_ci_files)}")
                ci_set = set(changed_ci_files)
                if WORKFLOW_PATH in ci_set:
                    # Workflow YAML itself changed: re-run all platform & enabled client jobs
                    # while keeping percommit_vet bounded to a representative 3-commit sample.
                    run_static = True
                    run_macos = True
                    run_windows = True
                    run_linux = True
                    selected_commits = select_ci_sample_commits(core_commits)
                    run_percommit = bool(selected_commits)
                    if has_fork_clients:
                        run_sfa = True
                        run_sfd = True
                        run_sfw = channel == "testing"
                else:
                    if ".github/scripts/percommit_vet.sh" in ci_set or ".github/scripts/vet_baseline.sh" in ci_set or ".github/scripts/prepare.py" in ci_set:
                        selected_commits = select_ci_sample_commits(core_commits)
                        run_percommit = bool(selected_commits)
                    if (
                        ".github/scripts/verify_sing_box.sh" in ci_set
                        or ".github/scripts/schema_check.sh" in ci_set
                        or ".github/scripts/verify_public_modules.py" in ci_set
                        or ".github/scripts/vet_baseline.sh" in ci_set
                        or ".github/scripts/prepare.py" in ci_set
                    ):
                        run_static = True
                    if ".github/scripts/vet_baseline.sh" in ci_set:
                        run_macos = True
                        run_windows = True
                    if ".github/scripts/check_android_reports.py" in ci_set and has_fork_clients:
                        run_sfa = True
                    if ".github/scripts/check_proto_compat.py" in ci_set and has_fork_clients:
                        run_sfd = True
            else:
                # Zero core changes, zero CI changes -> Bump / client pointer update or pure metadata re-sign
                change_kind = "bump_or_metadata_only"
                reasons.append("core commit sequence (core_tree & patch excluding .github/) is unchanged")

            if has_fork_clients:
                if client_info["sfa_sha"] != prev_sfa or not prev_plan.get("clients_verified", {}).get("sfa"):
                    run_sfa = True
                    sfa_commits_mode = "series" if client_info["sfa_sha"] != prev_sfa else "tip"
                    reasons.append(f"SFA pointer updated or unverified: {prev_sfa[:12]} -> {client_info['sfa_sha'][:12]}")
                if client_info["sfd_sha"] != prev_sfd or not prev_plan.get("clients_verified", {}).get("sfd"):
                    run_sfd = True
                    reasons.append(f"SFD pointer updated or unverified: {prev_sfd[:12]} -> {client_info['sfd_sha'][:12]}")
                if channel == "testing" and (
                    client_info["sfw_sha"] != prev_sfw or not prev_plan.get("clients_verified", {}).get("sfw")
                ):
                    run_sfw = True
                    reasons.append(f"SFW pointer updated or unverified: {prev_sfw[:12]} -> {client_info['sfw_sha'][:12]}")
        else:
            # Core commits changed on same base_sha (bugfix fold / new commit / drop / reorder)
            change_kind = "core_incremental"
            # Find first differing commit index
            min_len = min(len(prev_commits), len(core_commits))
            first_diff = 0
            while first_diff < min_len and prev_seq[first_diff] == curr_seq[first_diff]:
                first_diff += 1

            prev_patches = {c["patch"] for c in prev_commits}
            changed_non_ci_paths: set[str] = set()
            changed_indices: set[int] = set()
            for i in range(first_diff, len(core_commits)):
                c = core_commits[i]
                old_c = prev_commits[i] if i < len(prev_commits) else None
                if old_c is None or c["patch"] != old_c["patch"] or c["subject"] != old_c["subject"]:
                    if c["patch"] not in prev_patches or old_c is None or c["subject"] != old_c["subject"]:
                        changed_indices.add(i)
                        changed_non_ci_paths.update(c["non_ci_paths"])
                elif i == first_diff:
                    # Tree diverged right here (e.g. an earlier commit was dropped)
                    changed_indices.add(i)
                    changed_non_ci_paths.update(c["non_ci_paths"])

            # Also include paths from any dropped commits in prev_commits[first_diff:]
            curr_patches = {c["patch"] for c in core_commits}
            for old_c in prev_commits[first_diff:]:
                if old_c["patch"] not in curr_patches:
                    changed_non_ci_paths.update(old_c.get("non_ci_paths", []))

            go_changed = any(is_go_relevant_path(p) for p in changed_non_ci_paths)
            schema_changed = "docs/schema.json" in changed_non_ci_paths
            shared_changed = any(is_shared_core_change(p) for p in changed_non_ci_paths)

            if not go_changed and not changed_ci_files:
                # Pure non-Go change (e.g., docs/schema.json or markdown)
                run_static = schema_changed
                reasons.append(f"non-Go core change only: {sorted(changed_non_ci_paths)[:10]}")
            else:
                run_static = True
                run_macos = True
                run_windows = True
                run_linux = True
                affected_pkgs = {d for p in changed_non_ci_paths if (d := pkg_dir_of(p)) is not None}

                if shared_changed or not changed_indices:
                    selected_commits = [
                        c["sha"] for c in core_commits[first_diff:] if c["is_go_relevant"]
                    ]
                    reasons.append(
                        f"shared/mod core change at idx {first_diff}; checking {len(selected_commits)} commits from {first_diff}..tip"
                    )
                else:
                    picked: list[str] = []
                    last_go_idx = max((i for i, c in enumerate(core_commits) if c["is_go_relevant"]), default=-1)
                    for i in range(first_diff, len(core_commits)):
                        c = core_commits[i]
                        if not c["is_go_relevant"]:
                            continue
                        c_pkgs = {d for p in c["non_ci_paths"] if (d := pkg_dir_of(p)) is not None}
                        if (
                            i in changed_indices
                            or i == last_go_idx
                            or c["is_mod_or_tags"]
                            or bool(c_pkgs & affected_pkgs)
                        ):
                            picked.append(c["sha"])
                    selected_commits = picked
                    reasons.append(
                        f"incremental core change at idx {first_diff}; selected {len(selected_commits)}/{len(all_go_commits)} Go commits"
                    )
                run_percommit = bool(selected_commits)

            if has_fork_clients:
                sfa_trigger = any(
                    p.startswith(("experimental/libbox/", "cmd/internal/build_libbox/", "release/DEFAULT_BUILD_TAGS"))
                    or p in ("go.mod", "go.sum", "release/LDFLAGS", "Makefile")
                    for p in changed_non_ci_paths
                )
                sfd_trigger = any(
                    p in ("daemon/started_service.proto", "daemon/managed_service.proto", "experimental/boxdd/desktop_service.proto", "go.mod")
                    for p in changed_non_ci_paths
                )
                sfw_trigger = channel == "testing" and any(
                    p.startswith(("experimental/libbox/", "experimental/desktop/", "cmd/internal/stage_wintun/", "cmd/internal/update_windows_version/", "common/windivert/"))
                    or p in ("go.mod", "go.sum", "Makefile")
                    for p in changed_non_ci_paths
                )
                if client_info["sfa_sha"] != prev_sfa or not prev_plan.get("clients_verified", {}).get("sfa") or sfa_trigger:
                    run_sfa = True
                    sfa_commits_mode = "series" if client_info["sfa_sha"] != prev_sfa else "tip"
                if client_info["sfd_sha"] != prev_sfd or not prev_plan.get("clients_verified", {}).get("sfd") or sfd_trigger:
                    run_sfd = True
                if channel == "testing" and (
                    client_info["sfw_sha"] != prev_sfw or not prev_plan.get("clients_verified", {}).get("sfw") or sfw_trigger
                ):
                    run_sfw = True

    matrix_entries, shard_map = build_shards(selected_commits)
    vet_matrix = {"include": matrix_entries} if matrix_entries else {"include": [{"shard": "none", "count": 0}]}

    # Track whether core & each client will be verified as of this run succeeding
    prev_cv = (prev_plan or {}).get("clients_verified", {})
    clients_verified = {
        "sfa": has_fork_clients and (run_sfa or (bool(prev_cv.get("sfa")) and client_info["sfa_sha"] == (prev_plan or {}).get("clients", {}).get("sfa_sha"))),
        "sfd": has_fork_clients and (run_sfd or (bool(prev_cv.get("sfd")) and client_info["sfd_sha"] == (prev_plan or {}).get("clients", {}).get("sfd_sha"))),
        "sfw": has_fork_clients and channel == "testing" and (run_sfw or (bool(prev_cv.get("sfw")) and client_info["sfw_sha"] == (prev_plan or {}).get("clients", {}).get("sfw_sha"))),
    }
    core_verified = bool(
        (run_static and run_macos and run_windows and run_linux)
        or (
            prev_plan is not None
            and bool(prev_plan.get("core_verified"))
            and (
                change_kind in ("bump_or_metadata_only", "ci_only")
                or (change_kind == "core_incremental" and not run_percommit and not run_macos and not run_windows and not run_linux)
            )
        )
    )

    return {
        "schema_version": 1,
        "repository": repository,
        "branch": branch,
        "channel": channel,
        "head_sha": head_sha,
        "before_sha": before_sha,
        "base_sha": base_sha,
        "first_sha": first_sha,
        "core_tip": core_tip,
        "go_version": go_version,
        "go_sources": go_sources,
        "use_sing_ffi": use_sing_ffi,
        "has_ebpf": has_ebpf,
        "change_kind": change_kind,
        "reasons": reasons,
        "clients": {
            "mode": client_info["clients_mode"],
            "has_bump_commit": client_info["has_bump_commit"],
            "sfa_sha": client_info["sfa_sha"],
            "sfd_sha": client_info["sfd_sha"],
            "sfw_sha": client_info["sfw_sha"],
            "apple_sha": client_info["apple_sha"],
        },
        "clients_verified": clients_verified,
        "core_verified": core_verified,
        "ci_blobs": ci_blobs,
        "jobs": {
            "run_vet_baseline": run_static or run_percommit,
            "run_static": run_static,
            "run_percommit": run_percommit,
            "run_macos": run_macos,
            "run_windows": run_windows,
            "run_linux": run_linux,
            "run_sfa": run_sfa,
            "run_sfd": run_sfd,
            "run_sfw": run_sfw,
            "sfa_commits_mode": sfa_commits_mode,
        },
        "percommit": {
            "total_core_commits": len(core_commits),
            "total_go_commits": len(all_go_commits),
            "selected_count": len(selected_commits),
            "shard_count": len(matrix_entries),
            "vet_matrix": vet_matrix,
            "shards": shard_map,
        },
        "core_commits": core_commits,
    }


def write_github_outputs(plan: dict[str, Any], path: str) -> None:
    jobs = plan["jobs"]
    clients = plan["clients"]
    outputs = {
        "channel": plan["channel"],
        "go_version": plan["go_version"],
        "base_sha": plan["base_sha"],
        "first_sha": plan["first_sha"],
        "core_tip": plan["core_tip"],
        "before_sha": plan["before_sha"],
        "change_kind": plan["change_kind"],
        "use_sing_ffi": str(plan["use_sing_ffi"]).lower(),
        "has_ebpf": str(plan["has_ebpf"]).lower(),
        "clients_mode": clients["mode"],
        "sfa_sha": clients["sfa_sha"],
        "sfd_sha": clients["sfd_sha"],
        "sfw_sha": clients["sfw_sha"],
        "run_vet_baseline": str(jobs["run_vet_baseline"]).lower(),
        "run_static": str(jobs["run_static"]).lower(),
        "run_percommit": str(jobs["run_percommit"]).lower(),
        "run_macos": str(jobs["run_macos"]).lower(),
        "run_windows": str(jobs["run_windows"]).lower(),
        "run_linux": str(jobs["run_linux"]).lower(),
        "run_sfa": str(jobs["run_sfa"]).lower(),
        "run_sfd": str(jobs["run_sfd"]).lower(),
        "run_sfw": str(jobs["run_sfw"]).lower(),
        "sfa_commits_mode": jobs["sfa_commits_mode"],
        "vet_matrix": json.dumps(plan["percommit"]["vet_matrix"], separators=(",", ":")),
    }
    with open(path, "a", encoding="utf-8") as fh:
        for k, v in outputs.items():
            if "\n" in v:
                raise RuntimeError(f"Output {k} unexpectedly contains newline")
            fh.write(f"{k}={v}\n")


def write_step_summary(plan: dict[str, Any], path: str) -> None:
    jobs = plan["jobs"]
    clients = plan["clients"]
    pc = plan["percommit"]
    lines = [
        f"## Fork Verification Plan (`{plan['channel']}`)",
        "",
        f"- **Head SHA**: `{plan['head_sha']}`",
        f"- **Base SHA**: `{plan['base_sha']}` (`#1`: `{plan['first_sha'][:12]}`, core tip: `{plan['core_tip'][:12]}`)",
        f"- **Go Version**: `{plan['go_version']}` (sources: `{json.dumps(plan['go_sources'])}`)",
        f"- **Change Kind**: `{plan['change_kind']}`",
        f"- **Clients Mode**: `{clients['mode']}` (bump commit: `{clients['has_bump_commit']}`)",
        f"- **Per-commit Shards**: `{pc['selected_count']}/{pc['total_go_commits']}` Go commits across `{pc['shard_count']}` shard(s)",
        "",
        "### Scheduled Jobs",
        "| Job | Scheduled |",
        "|---|---|",
        f"| `vet_baseline` | `{jobs['run_vet_baseline']}` |",
        f"| `verify_static_and_builds` | `{jobs['run_static']}` |",
        f"| `percommit_vet` | `{jobs['run_percommit']}` ({pc['selected_count']} commits / {pc['shard_count']} shards) |",
        f"| `verify_macos` | `{jobs['run_macos']}` |",
        f"| `verify_windows` | `{jobs['run_windows']}` |",
        f"| `test_linux` | `{jobs['run_linux']}` |",
        f"| `verify_sfa` | `{jobs['run_sfa']}` (`{clients['sfa_sha'][:12] or 'skipped'}`, mode=`{jobs['sfa_commits_mode']}`) |",
        f"| `verify_sfd` | `{jobs['run_sfd']}` (`{clients['sfd_sha'][:12] or 'skipped'}`) |",
        f"| `verify_sfw` | `{jobs['run_sfw']}` (`{clients['sfw_sha'][:12] or 'skipped'}`) |",
        "",
        "### Reasons",
    ]
    for r in plan["reasons"]:
        lines.append(f"- {r}")
    lines.append("")
    with open(path, "a", encoding="utf-8") as fh:
        fh.write("\n".join(lines))


def main() -> int:
    parser = argparse.ArgumentParser(description="Compute fork-verify CI execution plan.")
    parser.add_argument("--repo", default=".", help="Path to sing-box git checkout")
    parser.add_argument("--repository", required=True, help="GitHub owner/repo")
    parser.add_argument("--ref-name", required=True, help="Branch name (e.g. reF1nd-testing-next)")
    parser.add_argument("--head-sha", required=True, help="Current HEAD full SHA")
    parser.add_argument("--before-sha", default="", help="Previous push SHA (github.event.before)")
    parser.add_argument("--plan-out", required=True, help="Output path for plan.json")
    parser.add_argument("--github-output", default="", help="Path to GITHUB_OUTPUT")
    parser.add_argument("--summary-out", default="", help="Path to GITHUB_STEP_SUMMARY")
    parser.add_argument("--prev-plan", default="", help="Optional local previous plan.json (for tests)")
    parser.add_argument("--no-github-api", action="store_true", help="Disable gh api lookup for previous plan")
    args = parser.parse_args()

    head_sha = git_text(args.repo, "rev-parse", "--verify", f"{args.head_sha}^{{commit}}")
    prev_plan: dict[str, Any] | None = None
    prev_note = "no previous plan"
    if args.prev_plan:
        with open(args.prev_plan, encoding="utf-8") as fh:
            prev_plan = json.load(fh)
        prev_note = f"loaded local prev_plan from {args.prev_plan}"
    elif not args.no_github_api:
        prev_plan, prev_note = load_previous_plan_from_github(
            args.repository, args.ref_name, args.before_sha
        )

    plan = decide_plan(
        repo=args.repo,
        repository=args.repository,
        branch=args.ref_name,
        head_sha=head_sha,
        before_sha=args.before_sha,
        prev_plan=prev_plan,
        prev_note=prev_note,
    )

    os.makedirs(os.path.dirname(os.path.abspath(args.plan_out)), exist_ok=True)
    with open(args.plan_out, "w", encoding="utf-8") as fh:
        json.dump(plan, fh, indent=2, ensure_ascii=False)
        fh.write("\n")

    if args.github_output:
        write_github_outputs(plan, args.github_output)
    if args.summary_out:
        write_step_summary(plan, args.summary_out)

    print(
        f"Prepared {plan['channel']} plan: kind={plan['change_kind']} go={plan['go_version']} "
        f"base={plan['base_sha'][:12]} core_tip={plan['core_tip'][:12]} "
        f"percommit={plan['percommit']['selected_count']}/{plan['percommit']['total_go_commits']} "
        f"({plan['percommit']['shard_count']} shards) clients={plan['clients']['mode']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
