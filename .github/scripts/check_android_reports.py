#!/usr/bin/env python3
"""Validate SFA Spotless, dual-baseline Legacy Lint reports, and SFA upstream base resolution."""

from __future__ import annotations

import argparse
from collections import Counter
import os
import re
import subprocess
import sys
import xml.etree.ElementTree as ET

# Only these exact documented testing-line fork MissingTranslation string keys
# are permitted beyond the compiled #1 baseline (which predates the commits adding them).
ALLOWED_TESTING_FORK_MISSING_TRANSLATIONS = {
    ("MissingTranslation", "app/src/main/res/values/strings.xml", "hide_from_recent_tasks"),
    ("MissingTranslation", "app/src/main/res/values/strings.xml", "error_stop_vpn_timeout"),
}

TASK_FAIL_RE = re.compile(r"^Execution failed for task '([^']+)'")
SPOTLESS_TASK_RE = re.compile(r"^:app:spotless[A-Za-z0-9_]*Check$")


def git_run(repo: str, *args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "--no-optional-locks", "-C", repo, *args],
        capture_output=True,
        text=True,
        check=check,
    )


def git_text(repo: str, *args: str) -> str:
    return git_run(repo, *args).stdout.strip()


def fork_changed_files(sfa_dir: str, base_sha: str) -> set[str]:
    out = git_text(sfa_dir, "diff", "--name-only", base_sha, "HEAD")
    return {line.strip().replace("\\", "/") for line in out.splitlines() if line.strip()}


def blob_matches_base(sfa_dir: str, base_sha: str, rel_path: str) -> bool:
    p1 = git_run(sfa_dir, "rev-parse", "--verify", f"{base_sha}:{rel_path}", check=False)
    p2 = git_run(sfa_dir, "rev-parse", "--verify", f"HEAD:{rel_path}", check=False)
    return p1.returncode == 0 and p2.returncode == 0 and p1.stdout.strip() == p2.stdout.strip()


def resolve_sfa_base(sfa_dir: str, refs: list[str]) -> int:
    head = git_text(sfa_dir, "rev-parse", "--verify", "HEAD^{commit}")
    head_name = git_text(sfa_dir, "log", "-1", "--format=%cn", head)
    head_email = git_text(sfa_dir, "log", "-1", "--format=%ce", head)

    candidates: list[tuple[str, str]] = []
    for ref in refs:
        if not ref:
            continue
        p = git_run(sfa_dir, "rev-parse", "--verify", f"{ref}^{{commit}}", check=False)
        if p.returncode != 0:
            continue
        mb = git_run(sfa_dir, "merge-base", head, p.stdout.strip(), check=False)
        if mb.returncode == 0 and mb.stdout.strip() and mb.stdout.strip() != head:
            candidates.append((f"merge-base:{ref}", mb.stdout.strip()))

    # Walk first-parent history from HEAD until committer diverges from fork committer.
    # Handles both lagging reF1nd mirror branches and force-pushed upstream branches.
    fp_out = git_text(sfa_dir, "log", "--first-parent", "-n", "200", "--format=%H\t%cn\t%ce", head)
    for line in fp_out.splitlines():
        parts = line.split("\t")
        if len(parts) != 3:
            continue
        sha, name, email = parts[0].strip(), parts[1].strip(), parts[2].strip()
        if sha != head and name != head_name and email != head_email:
            candidates.append(("committer-boundary", sha))
            break

    if not candidates:
        print(f"FAIL: could not determine SFA upstream base for {head} (refs={refs})", file=sys.stderr)
        return 1

    # Pick the most recent (deepest descendant) candidate along HEAD's ancestry.
    best_src, best_sha = candidates[0]
    for src, sha in candidates[1:]:
        if sha == best_sha:
            continue
        if git_run(sfa_dir, "merge-base", "--is-ancestor", best_sha, sha, check=False).returncode == 0:
            best_src, best_sha = src, sha

    # Confirm at least 1 fork commit exists after best_sha.
    cnt = int(git_text(sfa_dir, "rev-list", "--count", f"{best_sha}..{head}"))
    if cnt <= 0:
        print(f"FAIL: resolved SFA base {best_sha} ({best_src}) leaves 0 fork commits before {head}", file=sys.stderr)
        return 1

    print(f"Resolved SFA base={best_sha} via {best_src} ({cnt} fork commits; candidates={candidates})", file=sys.stderr)
    print(best_sha)
    return 0


def parse_spotless_violations(sfa_dir: str, lines: list[str]) -> list[str]:
    violating: list[str] = []
    in_block = False
    for raw_line in lines:
        line = raw_line.rstrip("\r\n")
        if "The following files had format violations:" in line:
            in_block = True
            continue
        if in_block:
            stripped = line.lstrip()
            if (
                stripped.startswith("Run '")
                or line.startswith("> Task ")
                or line.startswith("* What went wrong")
                or line.startswith("* Try:")
                or TASK_FAIL_RE.match(line)
            ):
                in_block = False
                continue
            if stripped.startswith(("@@", "+", "-", "·")):
                continue
            m = re.match(r"^\s{2,}([A-Za-z0-9_./+\\-]+\.(?:kt|kts|java))\s*$", line)
            if m:
                rel = m.group(1).replace("\\", "/")
                if rel.startswith("src/") or (not rel.startswith("app/") and os.path.exists(os.path.join(sfa_dir, "app", rel))):
                    rel = f"app/{rel}"
                violating.append(rel)
    return violating


def extract_gradle_failure_blocks(content: str) -> list[tuple[str, list[str]]]:
    """Return list of (task_name, block_lines) for every 'Execution failed for task ...' under '* What went wrong:'."""
    lines = content.splitlines()
    blocks: list[tuple[str, list[str]]] = []
    cur_task: str | None = None
    cur_lines: list[str] = []
    for raw in lines:
        line = raw.rstrip("\r\n")
        if line.startswith("* Try:") or line.startswith("* Exception is:") or line.startswith("* Get more help"):
            if cur_task is not None:
                blocks.append((cur_task, cur_lines))
                cur_task = None
                cur_lines = []
            continue
        m = TASK_FAIL_RE.match(line)
        if m:
            if cur_task is not None:
                blocks.append((cur_task, cur_lines))
            cur_task = m.group(1)
            cur_lines = [line]
        elif cur_task is not None:
            cur_lines.append(line)
    if cur_task is not None:
        blocks.append((cur_task, cur_lines))
    return blocks


def check_spotless(sfa_dir: str, base_sha: str, log_path: str, exit_code: int) -> int:
    if exit_code == 0:
        print("Spotless passed with 0 violations.")
        return 0
    if exit_code != 1:
        print(
            f"FAIL: Spotless exited with unexpected exit code {exit_code} (only 0 or 1 permitted; likely OOM/signal/crash).",
            file=sys.stderr,
        )
        return 1

    with open(log_path, encoding="utf-8", errors="replace") as fh:
        content = fh.read()

    blocks = extract_gradle_failure_blocks(content)
    violating: list[str] = []

    if blocks:
        for task_name, block_lines in blocks:
            if not SPOTLESS_TASK_RE.match(task_name):
                print(
                    f"FAIL: Non-spotless task failed during spotlessCheck: {task_name}",
                    file=sys.stderr,
                )
                return 1
            block_files = parse_spotless_violations(sfa_dir, block_lines)
            if not block_files:
                print(
                    f"FAIL: Spotless task {task_name} failed without a parseable format violation file list (formatter/config/dependency crash).",
                    file=sys.stderr,
                )
                return 1
            violating.extend(block_files)
    else:
        if "FAILURE: Build failed with an exception." in content or "* What went wrong:" in content:
            print(
                "FAIL: Gradle failed before any spotless task produced a format violation list.",
                file=sys.stderr,
            )
            return 1
        violating = parse_spotless_violations(sfa_dir, content.splitlines())

    if not violating:
        print(
            f"FAIL: Spotless exited with {exit_code} and no formatted file list was parsed (task/build error).",
            file=sys.stderr,
        )
        return 1

    changed = fork_changed_files(sfa_dir, base_sha)
    fork_bad: list[str] = []
    upstream_only: list[str] = []
    for rel in sorted(set(violating)):
        if rel in changed or not blob_matches_base(sfa_dir, base_sha, rel):
            fork_bad.append(rel)
        else:
            upstream_only.append(rel)

    for rel in upstream_only:
        print(f"::notice::Spotless violation only in unmodified upstream file: {rel}")

    if fork_bad:
        print("FAIL: Spotless violations found in fork-modified file(s):", file=sys.stderr)
        for rel in fork_bad:
            print(f"  - {rel}", file=sys.stderr)
        return 1

    print(f"Spotless OK for fork files ({len(upstream_only)} unmodified upstream file(s) noted).")
    return 0


def normalize_lint_path(sfa_dir: str, raw_file: str) -> str:
    abs_sfa = os.path.abspath(sfa_dir)
    if os.path.isabs(raw_file):
        try:
            rel = os.path.relpath(raw_file, abs_sfa)
        except ValueError:
            rel = raw_file
    else:
        rel = raw_file
    rel = rel.replace("\\", "/")
    if rel.startswith("src/") or (not rel.startswith("app/") and os.path.exists(os.path.join(abs_sfa, "app", rel))):
        rel = f"app/{rel}"
    return rel


def parse_lint_errors(sfa_dir: str, xml_path: str) -> list[dict[str, str]]:
    if not os.path.isfile(xml_path) or os.path.getsize(xml_path) == 0:
        raise RuntimeError(
            f"Missing or empty lint XML report at {xml_path} (Gradle task likely failed before lint completed)."
        )
    tree = ET.parse(xml_path)
    root = tree.getroot()
    errors: list[dict[str, str]] = []
    for issue in root.findall("issue"):
        sev = issue.attrib.get("severity", "")
        if sev not in ("Error", "Fatal"):
            continue
        loc = issue.find("location")
        raw_file = loc.attrib.get("file", "") if loc is not None else ""
        rel_file = normalize_lint_path(sfa_dir, raw_file) if raw_file else ""
        line = loc.attrib.get("line", "") if loc is not None else ""
        errors.append(
            {
                "id": issue.attrib.get("id", ""),
                "severity": sev,
                "file": rel_file,
                "line": line,
                "message": issue.attrib.get("message", ""),
            }
        )
    return errors


def verify_lint_gradle_log(label: str, exit_code: int, error_count: int, log_path: str) -> str | None:
    if exit_code not in (0, 1):
        return f"{label} lint Gradle exited with unexpected code {exit_code} (only 0 or 1 permitted; likely OOM/signal/crash)."
    if exit_code == 1 and error_count == 0:
        return f"{label} lint Gradle exited with 1, but XML reports 0 Error/Fatal issues (build/config error)."
    if exit_code == 1 and log_path:
        if not os.path.isfile(log_path):
            return f"{label} lint Gradle log missing at {log_path}."
        with open(log_path, encoding="utf-8", errors="replace") as fh:
            content = fh.read()
        blocks = extract_gradle_failure_blocks(content)
        if not blocks:
            return f"{label} lint Gradle exited with 1 but log has no 'Execution failed for task' block (crash/config failure)."
        for task_name, block_lines in blocks:
            if task_name != ":app:lintOtherLegacyDebug":
                return f"{label} lint Gradle failed in unexpected task {task_name}."
            if not any("Lint found errors in the project" in l for l in block_lines):
                return f"{label} lint task {task_name} failed for a non-lint reason (missing 'Lint found errors in the project')."
    return None


def error_key(e: dict[str, str]) -> tuple[str, str, str]:
    return (e["id"], e["file"], e["message"])


def is_allowed_testing_translation_delta(key: tuple[str, str, str], channel: str) -> bool:
    if channel != "testing":
        return False
    issue_id, rel_file, msg = key
    if issue_id != "MissingTranslation":
        return False
    m = re.match(r'^"([^"]+)" is not translated in ', msg)
    if not m:
        return False
    return (issue_id, rel_file, m.group(1)) in ALLOWED_TESTING_FORK_MISSING_TRANSLATIONS


def check_lint(
    sfa_dir: str,
    xml_path: str,
    baseline_xml_path: str,
    cand_exit: int,
    base_exit: int,
    cand_log: str,
    base_log: str,
    channel: str,
) -> int:
    try:
        cand_errors = parse_lint_errors(sfa_dir, xml_path)
        base_errors = parse_lint_errors(sfa_dir, baseline_xml_path)
    except RuntimeError as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1

    for err_msg in (
        verify_lint_gradle_log("Candidate", cand_exit, len(cand_errors), cand_log),
        verify_lint_gradle_log("Baseline", base_exit, len(base_errors), base_log),
    ):
        if err_msg:
            print(f"FAIL: {err_msg}", file=sys.stderr)
            return 1

    print(
        f"Legacy Lint ({channel}): candidate errors={len(cand_errors)} (rc={cand_exit}), "
        f"baseline errors={len(base_errors)} (rc={base_exit})"
    )
    for e in cand_errors:
        print(f"  - [{e['severity']}] {e['id']} {e['file']}:{e['line']} — {e['message']}")

    new_api = [e for e in cand_errors if e["id"] == "NewApi"]
    if new_api:
        print(f"FAIL: Found {len(new_api)} NewApi error(s) in candidate legacy lint!", file=sys.stderr)
        return 1

    cand_counts = Counter(error_key(e) for e in cand_errors)
    base_counts = Counter(error_key(e) for e in base_errors)
    delta = cand_counts - base_counts

    unexpected: list[tuple[tuple[str, str, str], int]] = []
    allowed_notes: list[tuple[tuple[str, str, str], int]] = []
    for k, count in sorted(delta.items()):
        if count == 1 and is_allowed_testing_translation_delta(k, channel):
            allowed_notes.append((k, count))
        else:
            unexpected.append((k, count))

    for (issue_id, rel_file, msg), count in allowed_notes:
        print(f"::notice::Allowed known testing fork MissingTranslation delta (x{count}): {rel_file} — {msg}")

    if unexpected:
        print("FAIL: Found new/unexpected Legacy Lint Error/Fatal diagnostics beyond baseline:", file=sys.stderr)
        for (issue_id, rel_file, msg), count in unexpected:
            print(f"  - +{count} [{issue_id}] {rel_file} — {msg}", file=sys.stderr)
        return 1

    print("Legacy Lint PASSED: NewApi=0 and candidate matches baseline exactly (plus known testing translation delta if any).")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Check SFA Spotless, dual-baseline Legacy Lint, or resolve SFA base.")
    parser.add_argument("--mode", choices=("spotless", "lint", "resolve-base"), required=True)
    parser.add_argument("--sfa-dir", required=True)
    parser.add_argument("--base", default="", help="SFA upstream base SHA (for spotless)")
    parser.add_argument("--ref", action="append", default=[], help="Candidate upstream ref (for resolve-base)")
    parser.add_argument("--log", default="", help="Candidate Gradle log file")
    parser.add_argument("--baseline-log", default="", help="Baseline Gradle log file (for lint)")
    parser.add_argument("--exit-code", type=int, default=0, help="Candidate Gradle exit code")
    parser.add_argument("--baseline-exit-code", type=int, default=0, help="Baseline Gradle exit code (for lint)")
    parser.add_argument("--xml", default="", help="Candidate Lint XML report path")
    parser.add_argument("--baseline-xml", default="", help="Baseline Lint XML report path")
    parser.add_argument("--channel", default="testing")
    args = parser.parse_args()

    if args.mode == "resolve-base":
        return resolve_sfa_base(args.sfa_dir, args.ref)
    if args.mode == "spotless":
        if not args.base:
            print("--base is required for spotless mode", file=sys.stderr)
            return 2
        return check_spotless(args.sfa_dir, args.base, args.log, args.exit_code)
    if not args.baseline_xml:
        print("--baseline-xml is required for lint mode", file=sys.stderr)
        return 2
    return check_lint(
        args.sfa_dir,
        args.xml,
        args.baseline_xml,
        args.exit_code,
        args.baseline_exit_code,
        args.log,
        args.baseline_log,
        args.channel,
    )


if __name__ == "__main__":
    raise SystemExit(main())
