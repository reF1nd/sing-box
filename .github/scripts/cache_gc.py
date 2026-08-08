#!/usr/bin/env python3
"""Garbage-collect superseded and oldest fork-verify-* GitHub Actions caches within a 9 GiB repo budget."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys

PREFIX = "fork-verify-"
BUDGET_BYTES = 9 * 1024 * 1024 * 1024


def gh_json(endpoint: str) -> dict:
    out = subprocess.check_output(["gh", "api", "--paginate", "--slurp", endpoint], text=True)
    pages = json.loads(out)
    if isinstance(pages, list):
        caches = []
        for page in pages:
            caches.extend(page.get("actions_caches", []))
        return {"actions_caches": caches}
    return pages


def family_of(key: str) -> str:
    fam = key
    while True:
        stripped = re.sub(r"-[0-9a-f]{16,}$", "", fam)
        if stripped == fam:
            break
        fam = stripped
    return fam


def main() -> int:
    repo = os.environ.get("GITHUB_REPOSITORY")
    if not repo:
        print("GITHUB_REPOSITORY is required", file=sys.stderr)
        return 1

    data = gh_json(f"repos/{repo}/actions/caches?per_page=100")
    rows = data.get("actions_caches", [])
    total_all = sum(int(r.get("size_in_bytes", 0)) for r in rows)
    own = [r for r in rows if str(r.get("key", "")).startswith(PREFIX)]
    other_bytes = total_all - sum(int(r.get("size_in_bytes", 0)) for r in own)

    print(
        f"Current repo caches: total={total_all >> 20} MiB "
        f"(fork-verify={sum(int(r['size_in_bytes']) for r in own) >> 20} MiB across {len(own)} entries, "
        f"other={other_bytes >> 20} MiB across {len(rows) - len(own)} entries)"
    )

    newest: dict[tuple[str, str], dict] = {}
    for r in own:
        group = (str(r.get("ref", "")), family_of(str(r.get("key", ""))))
        if group not in newest or str(r.get("created_at", "")) > str(newest[group].get("created_at", "")):
            newest[group] = r

    doomed = [r for r in own if newest[(str(r.get("ref", "")), family_of(str(r.get("key", ""))))] is not r]
    kept_own = [r for r in own if r not in doomed]
    remaining_total = other_bytes + sum(int(r.get("size_in_bytes", 0)) for r in kept_own)

    for r in sorted(kept_own, key=lambda e: str(e.get("last_accessed_at", ""))):
        if remaining_total <= BUDGET_BYTES:
            break
        doomed.append(r)
        remaining_total -= int(r.get("size_in_bytes", 0))

    deleted_bytes = 0
    deleted_count = 0
    failed_count = 0
    for r in doomed:
        cid = r["id"]
        sz = int(r.get("size_in_bytes", 0))
        print(f"DELETE {sz >> 20} MiB id={cid} key={r.get('key')} ref={r.get('ref')}")
        res = subprocess.run(
            ["gh", "api", "-X", "DELETE", f"repos/{repo}/actions/caches/{cid}"],
            capture_output=True,
            text=True,
        )
        if res.returncode == 0:
            deleted_bytes += sz
            deleted_count += 1
        else:
            failed_count += 1
            print(f"WARN failed deleting cache {cid}: {res.stderr.strip()}", file=sys.stderr)

    if other_bytes > BUDGET_BYTES:
        print(
            f"::warning::Non-{PREFIX} caches alone occupy {other_bytes >> 20} MiB (> {BUDGET_BYTES >> 20} MiB budget)."
        )

    final_total = total_all - deleted_bytes
    print(
        f"Cache GC complete: planned={len(doomed)} deleted={deleted_count} failed={failed_count} "
        f"({deleted_bytes >> 20} MiB freed), estimated remaining repo total={final_total >> 20} MiB"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
