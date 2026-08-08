#!/usr/bin/env python3
"""验证下游提交范围（含中间提交）引用的公开 fork Go 模块版本及 go.sum 校验和。

用法:
  verify_public_modules.py [--prefix github.com/reF1nd/] [--scratchpad <目录>] [--retries N] <仓库目录>:<提交范围> ...
"""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time


def parse_target(spec: str) -> tuple[str, str]:
    if ":" not in spec:
        raise argparse.ArgumentTypeError(f"目标格式应为 <仓库目录>:<提交范围>，收到: {spec}")
    repo_dir, rev_range = spec.rsplit(":", 1)
    repo_dir = os.path.abspath(os.path.expanduser(repo_dir))
    if not os.path.isdir(repo_dir):
        raise argparse.ArgumentTypeError(f"仓库目录不存在: {repo_dir}")
    if not rev_range:
        raise argparse.ArgumentTypeError(f"提交范围为空: {spec}")
    return repo_dir, rev_range


def collect_versions(targets: list[tuple[str, str]], prefix: str) -> dict[tuple[str, str], dict]:
    escaped = re.escape(prefix)
    mod_re = re.compile(rf"({escaped}[A-Za-z0-9._/-]+)\s+(v[0-9]+\.[0-9]+\.[0-9]+[^\s]*)")
    mod_files = ("go.mod", "test/go.mod")
    sum_files = ("go.sum", "test/go.sum")

    found: dict[tuple[str, str], dict] = {}
    for repo_dir, rev_range in targets:
        repo_name = os.path.basename(repo_dir.rstrip("/"))
        commits = subprocess.check_output(
            ["git", "--no-optional-locks", "-C", repo_dir, "rev-list", "--reverse", rev_range],
            text=True,
        ).split()
        for commit in commits:
            short = f"{repo_name}:{commit[:9]}"
            for mf in mod_files:
                res = subprocess.run(
                    ["git", "--no-optional-locks", "-C", repo_dir, "show", f"{commit}:{mf}"],
                    capture_output=True,
                    text=True,
                )
                if res.returncode != 0:
                    continue
                for match in mod_re.finditer(res.stdout):
                    key = (match.group(1), match.group(2))
                    entry = found.setdefault(
                        key, {"refs": set(), "mod_sums": set(), "gomod_sums": set()}
                    )
                    entry["refs"].add(f"{short}:{mf}")
            for sf in sum_files:
                res = subprocess.run(
                    ["git", "--no-optional-locks", "-C", repo_dir, "show", f"{commit}:{sf}"],
                    capture_output=True,
                    text=True,
                )
                if res.returncode != 0:
                    continue
                for line in res.stdout.splitlines():
                    parts = line.split()
                    if len(parts) != 3 or not parts[0].startswith(prefix):
                        continue
                    mod, ver_raw, digest = parts
                    if ver_raw.endswith("/go.mod"):
                        ver = ver_raw[: -len("/go.mod")]
                        bucket = "gomod_sums"
                    else:
                        ver = ver_raw
                        bucket = "mod_sums"
                    key = (mod, ver)
                    entry = found.setdefault(
                        key, {"refs": set(), "mod_sums": set(), "gomod_sums": set()}
                    )
                    entry[bucket].add(digest)
                    entry["refs"].add(f"{short}:{sf}")
    return found


def download_with_retries(
    spec: str, cwd: str, env: dict[str, str], retries: int, retry_delay: float
) -> subprocess.CompletedProcess[str]:
    last: subprocess.CompletedProcess[str] | None = None
    for attempt in range(1, retries + 1):
        proc = subprocess.run(
            ["go", "mod", "download", "-json", spec],
            cwd=cwd,
            env=env,
            capture_output=True,
            text=True,
        )
        last = proc
        if proc.returncode == 0:
            try:
                data = json.loads(proc.stdout)
                if not data.get("Error"):
                    return proc
            except json.JSONDecodeError:
                pass
        if attempt < retries:
            time.sleep(retry_delay * attempt)
    assert last is not None
    return last


def main() -> int:
    parser = argparse.ArgumentParser(
        description="核对下游提交范围引用的公开 fork Go 模块版本是否可从 proxy.golang.org 下载且哈希一致。"
    )
    parser.add_argument(
        "--prefix",
        default="github.com/reF1nd/",
        help="要校验的模块路径前缀（默认: github.com/reF1nd/）",
    )
    parser.add_argument(
        "--scratchpad",
        default=None,
        help="临时模块缓存父目录（省略时使用系统临时目录）",
    )
    parser.add_argument(
        "--retries",
        type=int,
        default=3,
        help="公开代理瞬时错误最大重试次数（默认: 3）",
    )
    parser.add_argument(
        "--retry-delay",
        type=float,
        default=5.0,
        help="重试基础退避秒数（默认: 5.0）",
    )
    parser.add_argument(
        "--keep-temp",
        action="store_true",
        help="排障用：保留临时 public-modules.* 目录",
    )
    parser.add_argument(
        "--allow-empty",
        action="store_true",
        help="未找到匹配前缀的模块版本时仍返回 0",
    )
    parser.add_argument(
        "targets",
        nargs="+",
        type=parse_target,
        help="一个或多个 <仓库目录>:<提交范围>（例如 ~/sing-box:BASE..TIP）",
    )
    args = parser.parse_args()

    mod_versions = collect_versions(args.targets, args.prefix)
    print(f"扫描到 {len(mod_versions)} 个去重后的 {args.prefix}* 模块版本：")
    for (mod, ver), info in sorted(mod_versions.items()):
        print(
            f"  {mod}@{ver} (refs={len(info['refs'])}, "
            f"mod_sums={len(info['mod_sums'])}, gomod_sums={len(info['gomod_sums'])})"
        )

    if not mod_versions:
        if args.allow_empty:
            print("未发现匹配模块版本（已指定 --allow-empty，跳过下载校验）。")
            return 0
        print("错误：未找到任何匹配前缀的模块版本，请核对提交范围或前缀。", file=sys.stderr)
        return 2

    parent_dir = os.path.abspath(os.path.expanduser(args.scratchpad)) if args.scratchpad else None
    if parent_dir:
        os.makedirs(parent_dir, exist_ok=True)
    check_dir = tempfile.mkdtemp(prefix="public-modules.", dir=parent_dir)
    print(f"\n开始通过 https://proxy.golang.org 校验（临时目录 {check_dir}）：")

    failed = 0
    try:
        cache_dir = os.path.join(check_dir, "cache")
        env = os.environ.copy()
        env.update(
            {
                "GOWORK": "off",
                "GOTOOLCHAIN": "local",
                "GOMODCACHE": cache_dir,
                "GOPROXY": "https://proxy.golang.org",
                "GONOPROXY": "none",
                "GONOSUMDB": "none",
                "GOPRIVATE": "",
                "GOSUMDB": "sum.golang.org",
            }
        )
        for (mod, ver), info in sorted(mod_versions.items()):
            spec = f"{mod}@{ver}"
            proc = download_with_retries(spec, check_dir, env, max(1, args.retries), args.retry_delay)
            if proc.returncode != 0:
                print(
                    f"FAIL {spec}: exit={proc.returncode}\n"
                    f"     stdout={proc.stdout.strip()}\n"
                    f"     stderr={proc.stderr.strip()}"
                )
                failed += 1
                continue
            try:
                data = json.loads(proc.stdout)
            except json.JSONDecodeError as exc:
                print(f"FAIL {spec}: 无法解析 JSON 输出 ({exc})\n     raw={proc.stdout.strip()}")
                failed += 1
                continue
            if data.get("Error"):
                print(f"FAIL {spec}: {data['Error']}")
                failed += 1
                continue

            got_path = data.get("Path")
            got_ver = data.get("Version")
            got_sum = data.get("Sum")
            got_gomod = data.get("GoModSum")
            errs = []
            if got_path != mod:
                errs.append(f"Path 不符: got={got_path} expected={mod}")
            if got_ver != ver:
                errs.append(f"Version 不符: got={got_ver} expected={ver}")
            if info["mod_sums"] and info["mod_sums"] != {got_sum}:
                errs.append(f"Sum 不符: go.sum={sorted(info['mod_sums'])} proxy={got_sum}")
            if info["gomod_sums"] and info["gomod_sums"] != {got_gomod}:
                errs.append(f"GoModSum 不符: go.sum={sorted(info['gomod_sums'])} proxy={got_gomod}")

            if errs:
                print(f"FAIL {spec}: {'; '.join(errs)}")
                failed += 1
            else:
                note = ""
                if not info["mod_sums"] and info["gomod_sums"]:
                    note = " [go.sum 仅有 /go.mod 行]"
                elif not info["mod_sums"] and not info["gomod_sums"]:
                    note = " [未在 go.sum 找到记录，仅校验代理可下载]"
                print(f"OK   {spec}\n     Sum={got_sum} GoModSum={got_gomod}{note}")
    finally:
        if not args.keep_temp:
            subprocess.run(["chmod", "-R", "u+w", check_dir], check=False)
            shutil.rmtree(check_dir, ignore_errors=True)
        else:
            print(f"已保留临时目录: {check_dir}")

    print(f"\n=== 公开代理校验完成：共 {len(mod_versions)} 个，失败 {failed} 个 ===")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
