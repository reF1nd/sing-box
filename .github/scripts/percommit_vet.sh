#!/usr/bin/env bash
# 逐提交构建与 vet，只在本轮专用 detached 临时工作区运行。
# 用法: percommit_vet.sh <worktree> <base> <tip> [--vet-baseline <目录>] [--reuse <上次日志>] [--clean-below <G>] [--commits <sha列表文件>] [--pkgs <逗号分隔包列表>] [--darwin-cgo <0|1>] [--full]
set -euo pipefail

[[ $# -ge 3 ]] || { sed -n '2,3p' "$0"; exit 1; }
HERE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
source "$HERE/vet_baseline.sh"
wt=$1 base=$2 tip=$3
shift 3
reuse="" clean_below=0 baseline_dir="" commits_file="" pkgs_arg="" full_mode=0
if [[ $(uname -s) == Darwin ]]; then
    darwin_cgo="1"
else
    darwin_cgo="0"
fi
while [[ $# -gt 0 ]]; do
    case $1 in
    --vet-baseline) [[ $# -ge 2 && -n $2 ]] || exit 1; baseline_dir=$2; shift 2 ;;
    --reuse) [[ $# -ge 2 ]] || exit 1; reuse=$2; shift 2 ;;
    --clean-below) [[ $# -ge 2 && $2 =~ ^[0-9]+$ ]] || { echo "清理阈值必须是非负整数" >&2; exit 1; }; clean_below=$2; shift 2 ;;
    --commits) [[ $# -ge 2 && -n $2 ]] || exit 1; commits_file=$2; shift 2 ;;
    --pkgs) [[ $# -ge 2 && -n $2 ]] || exit 1; pkgs_arg=$2; shift 2 ;;
    --darwin-cgo) [[ $# -ge 2 && ($2 == 0 || $2 == 1) ]] || { echo "--darwin-cgo 必须为 0 或 1" >&2; exit 1; }; darwin_cgo=$2; shift 2 ;;
    --full) full_mode=1; shift ;;
    *) echo "未知参数: $1" >&2; exit 1 ;;
    esac
done
if [[ $full_mode -eq 1 && -n $pkgs_arg ]]; then
    echo "--pkgs 不能与 --full 同时使用" >&2
    exit 1
fi
if [[ -n $reuse && -n $pkgs_arg ]]; then
    echo "--reuse 不能与 --pkgs 混用，避免窄包日志误充当全量结果" >&2
    exit 1
fi
reuse_text="" darwin_baseline="" linux_baseline="" baseline_id="" commits_list=""
[[ -z $reuse ]] || reuse_text=$(cat -- "$reuse")
[[ -z $commits_file ]] || commits_list=$(cat -- "$commits_file")
if [[ -n $baseline_dir ]]; then
    darwin_baseline=$(load_vet_baseline "$baseline_dir/darwin.log")
    linux_baseline=$(load_vet_baseline "$baseline_dir/linux-arm64.log")
    baseline_id=$(printf '%s\0%s' "$darwin_baseline" "$linux_baseline" | git hash-object --stdin)
fi

cd "$wt"
if git symbolic-ref -q HEAD >/dev/null; then
    echo "必须使用本轮专用的 detached 临时工作区" >&2
    exit 1
fi
[[ -z $(git status --porcelain) ]] || { echo "worktree 不干净: $wt" >&2; exit 1; }

base_sha=$(git rev-parse --verify "${base}^{commit}")
tip_sha=$(git rev-parse --verify "${tip}^{commit}")

check() {
    local label=$1 baseline=$2 out status
    shift 2
    if out=$("$@" 2>&1); then
        return
    else
        status=$?
    fi
    if matches_vet_baseline "$status" "$baseline" "$out"; then
        commit_baseline=1
        label="BASELINE $label"
    else
        commit_fail=1
        label="FAIL $label"
        if [[ $status == 1 && -n ${baseline_dir:-} ]]; then
            local exp_norm act_norm
            exp_norm=$(normalize_vet_output "$baseline" || true)
            act_norm=$(normalize_vet_output "$out" || true)
            diagnostics+="      [vet-baseline mismatch] expected=${exp_norm//$'\n'/ | } ; actual=${act_norm//$'\n'/ | }"$'\n'
        fi
    fi
    diagnostics+="$(print_check_diagnostics "$label" "$status" "$out")"$'\n'
}

filter_baseline_for_pkgs() {
    local baseline=$1
    shift
    [[ -n $baseline ]] || return 0
    local has_daemon=0 has_libbox=0 p
    for p in "$@"; do
        case $p in
            ./...|github.com/sagernet/sing-box/daemon) has_daemon=1 ;;
            github.com/sagernet/sing-box/experimental/libbox) has_libbox=1 ;;
        esac
        [[ $p == ./... ]] && has_libbox=1
    done
    local out="" line
    while IFS= read -r line; do
        case $line in
            '# github.com/sagernet/sing-box/daemon'|daemon/managed_service.go:*)
                [[ $has_daemon -eq 1 ]] && out+="$line"$'\n'
                ;;
            '# github.com/sagernet/sing-box/experimental/libbox'|experimental/libbox/debug.go:*)
                [[ $has_libbox -eq 1 ]] && out+="$line"$'\n'
                ;;
        esac
    done <<<"$baseline"
    printf '%s' "${out%$'\n'}"
}

# 用 Go 自身的 go list -e 计算目标平台/tags 下当前提交实际受影响的包（改动包 + 传递反向依赖闭包）。
# 若解析异常返回 __ALL__ 退回全量 ./...。
affected_pkgs_for_target() {
    local commit=$1 goos=$2 goarch=$3 cgo=$4 tags=$5
    python3 - "$commit" "$goos" "$goarch" "$cgo" "$tags" <<'PY'
import json, os, subprocess, sys
from collections import defaultdict, deque

commit, goos, goarch, cgo, tags = sys.argv[1:6]

def git(*args):
    return subprocess.check_output(["git", "--no-optional-locks", *args], text=True, stderr=subprocess.DEVNULL)

has_parent = subprocess.run(
    ["git", "--no-optional-locks", "rev-parse", "-q", "--verify", f"{commit}^"],
    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
).returncode == 0

raw_status = git("diff-tree", "--no-commit-id", "--name-status", "-r", "-m", "--first-parent", commit)
changed = []
for line in raw_status.splitlines():
    if not line.strip():
        continue
    parts = line.split("\t")
    st = parts[0]
    if st.startswith(("R", "C")) and len(parts) >= 3:
        changed.append(("D", parts[1]))
        changed.append(("A", parts[2]))
    elif len(parts) >= 2:
        changed.append((st[0], parts[1]))

env = os.environ.copy()
env["GOOS"] = goos
env["GOARCH"] = goarch
if cgo != "":
    env["CGO_ENABLED"] = cgo

try:
    list_out = subprocess.check_output(
        ["go", "list", "-e", "-json", "-tags", tags, "./..."],
        env=env, text=True, stderr=subprocess.DEVNULL,
    )
except Exception:
    print("__ALL__")
    sys.exit(0)

pkgs = {}
rev = defaultdict(set)
dec = json.JSONDecoder()
idx, n = 0, len(list_out)
while idx < n:
    while idx < n and list_out[idx].isspace():
        idx += 1
    if idx >= n:
        break
    obj, idx = dec.raw_decode(list_out, idx)
    imp = obj.get("ImportPath")
    if not imp:
        continue
    pkgs[imp] = obj
    for dep in set(obj.get("Imports") or []) | set(obj.get("TestImports") or []) | set(obj.get("XTestImports") or []):
        rev[dep].add(imp)

try:
    mod_path = subprocess.check_output(["go", "list", "-m"], env=env, text=True).strip()
except Exception:
    print("__ALL__")
    sys.exit(0)

def pkg_of(rel_path):
    d = os.path.dirname(rel_path)
    return mod_path if not d or d == "." else f"{mod_path}/{d}"

def build_tag_changed(rel_path):
    if not has_parent:
        return True
    try:
        diff = git("diff", f"{commit}^", commit, "--", rel_path)
    except Exception:
        return True
    for line in diff.splitlines():
        if line.startswith(("+", "-")) and not line.startswith(("+++", "---")):
            body = line[1:].lstrip()
            if body.startswith(("//go:build", "// +build")):
                return True
    return False

nontest_seeds = set()
test_only_seeds = set()

for st, rel in changed:
    if rel.startswith("test/"):
        continue
    is_code = rel.endswith((".go", ".s", ".c", ".h")) or rel.startswith("common/windivert/assets/")
    if not is_code:
        continue
    imp = pkg_of(rel)
    base_name = os.path.basename(rel)
    obj = pkgs.get(imp)

    if st == "D" or not os.path.exists(rel):
        if rel.endswith("_test.go"):
            test_only_seeds.add(imp)
        else:
            nontest_seeds.add(imp)
        continue

    if obj is None:
        if st != "A" and build_tag_changed(rel):
            nontest_seeds.add(imp)
        continue

    matched_nontest = set(obj.get("GoFiles") or []) | set(obj.get("CgoFiles") or []) | set(obj.get("SFiles") or []) | set(obj.get("CFiles") or []) | set(obj.get("HFiles") or [])
    matched_test = set(obj.get("TestGoFiles") or []) | set(obj.get("XTestGoFiles") or [])
    matched_embed = set(obj.get("EmbedFiles") or [])
    rel_in_pkg = os.path.relpath(rel, os.path.dirname(rel) or ".")

    if base_name in matched_nontest or rel_in_pkg in matched_embed or any(rel.endswith("/" + ef) for ef in matched_embed):
        nontest_seeds.add(imp)
    elif base_name in matched_test:
        test_only_seeds.add(imp)
    elif obj.get("Error"):
        nontest_seeds.add(imp)
    elif st != "A" and build_tag_changed(rel):
        nontest_seeds.add(imp)

affected = set()
q = deque(nontest_seeds)
visited = set(nontest_seeds)
while q:
    cur = q.popleft()
    if cur in pkgs:
        affected.add(cur)
    for parent in rev.get(cur, ()):
        if parent not in visited:
            visited.add(parent)
            q.append(parent)

for p in test_only_seeds:
    if p in pkgs:
        affected.add(p)

for p in sorted(affected):
    print(p)
PY
}

resolve_explicit_pkgs_for_target() {
    local goos=$1 goarch=$2 cgo=$3 tags=$4
    shift 4
    local -a env_cmd=(env "GOOS=$goos" "GOARCH=$goarch")
    [[ -n $cgo ]] && env_cmd+=("CGO_ENABLED=$cgo")
    local list_out
    list_out=$("${env_cmd[@]}" go list -e -json -tags "$tags" "$@" 2>/dev/null) || return 1
    python3 -c '
import json, sys
s = sys.stdin.read()
dec = json.JSONDecoder()
i, n = 0, len(s)
while i < n:
    while i < n and s[i].isspace():
        i += 1
    if i >= n:
        break
    obj, i = dec.raw_decode(s, i)
    imp = obj.get("ImportPath")
    if not imp:
        continue
    has_src = any(obj.get(k) for k in ("GoFiles", "CgoFiles", "TestGoFiles", "XTestGoFiles"))
    err = (obj.get("Error") or {}).get("Err") or ""
    if has_src or (err and "build constraints exclude all Go files" not in err):
        print(imp)
' <<<"$list_out"
}

append_tag_once() {
    local current=$1 extra=$2
    case ",$current," in
        *,"$extra",*) printf '%s' "$current" ;;
        *) printf '%s,%s' "$current" "$extra" ;;
    esac
}

test_vet() {
    local t_tags
    t_tags=$(append_tag_once "$T" "with_gvisor")
    (cd test && go vet -tags "$t_tags" .)
}

# 校验提交列表位于 base..tip、无重复且非空。
declare -A range_order=()
idx=0
while IFS= read -r rc; do
    [[ -z $rc ]] && continue
    idx=$((idx + 1))
    range_order[$rc]=$idx
done < <(git rev-list --reverse "${base_sha}..${tip_sha}")

declare -a commits=()
if [[ -n $commits_file ]]; then
    declare -A seen_commits=()
    prev_pos=0
    while IFS= read -r line; do
        line=${line%%#*}
        read -r tok _ <<<"$line" || true
        [[ -z ${tok:-} ]] && continue
        resolved=$(git rev-parse --verify "${tok}^{commit}") || { echo "无效提交: $tok" >&2; exit 1; }
        pos=${range_order[$resolved]:-0}
        if [[ $pos -eq 0 ]]; then
            echo "提交不在 ${base_sha}..${tip_sha} 范围内: $resolved" >&2
            exit 1
        fi
        if [[ -n ${seen_commits[$resolved]:-} ]]; then
            echo "提交列表存在重复项: $resolved" >&2
            exit 1
        fi
        if [[ $pos -lt $prev_pos ]]; then
            echo "提交列表顺序与 ${base_sha}..${tip_sha} 不一致: $resolved" >&2
            exit 1
        fi
        seen_commits[$resolved]=1
        prev_pos=$pos
        commits+=("$resolved")
    done <<<"$commits_list"
    if [[ ${#commits[@]} -eq 0 ]]; then
        echo "--commits 文件未包含任何有效提交: $commits_file" >&2
        exit 1
    fi
else
    while IFS= read -r rc; do
        [[ -z $rc ]] && continue
        commits+=("$rc")
    done < <(git rev-list --reverse "${base_sha}..${tip_sha}")
fi

fail=0 ok_count=0 baseline_count=0 skip_count=0 fail_count=0 clean_count=0
gocache_dir=$(go env GOCACHE)
[[ -n $gocache_dir ]] && mkdir -p "$gocache_dir"

for c in "${commits[@]}"; do
    short=$(git rev-parse --short=9 "$c")
    subject=$(git log -1 --format=%s "$c")
    if [[ -n $reuse_text ]]; then
        if grep -Eq "^(OK   ($c|$short) |SKIP $c OK )" <<<"$reuse_text"; then
            printf 'SKIP %s OK %s\n' "$c" "$subject"
            skip_count=$((skip_count + 1))
            continue
        fi
        if [[ -n $baseline_id ]] && grep -Eq "^(BASELINE $c $baseline_id |SKIP $c BASELINE $baseline_id )" <<<"$reuse_text"; then
            printf 'SKIP %s BASELINE %s %s\n' "$c" "$baseline_id" "$subject"
            skip_count=$((skip_count + 1))
            continue
        fi
    fi
    has_gomod=0 has_root_go=0 has_root_nontest_go=0 has_test_mod=0
    changed=$(git diff-tree --no-commit-id --name-only -r -m --first-parent "$c")
    while IFS= read -r f; do
        [[ -z $f ]] && continue
        case $f in
            go.mod|go.sum|test/go.mod|test/go.sum|release/DEFAULT_BUILD_TAGS*|release/LDFLAGS)
                has_gomod=1
                ;;
            test/*.go|test/*/*.go|test/*.s|test/*.c|test/*.h)
                has_test_mod=1
                ;;
            common/windivert/assets/*)
                has_root_go=1
                has_root_nontest_go=1
                ;;
            *_test.go)
                has_root_go=1
                ;;
            *.go|*.s|*.c|*.h)
                has_root_go=1
                has_root_nontest_go=1
                ;;
        esac
    done <<<"$changed"
    if [[ $full_mode -eq 0 && $has_gomod -eq 0 && $has_root_go -eq 0 && $has_test_mod -eq 0 ]]; then
        printf 'SKIP %s OK (non-go) %s\n' "$c" "$subject"
        skip_count=$((skip_count + 1))
        continue
    fi
    if [[ $clean_below -gt 0 ]]; then
        mkdir -p "$gocache_dir"
        avail=$(df -Pk "$gocache_dir" | awk 'NR==2 {print int($4 / 1024 / 1024)}')
        [[ $avail =~ ^[0-9]+$ ]] || { echo "无法读取缓存磁盘的可用空间" >&2; exit 1; }
        if [[ $avail -lt $clean_below ]]; then
            go clean -cache
            clean_count=$((clean_count + 1))
            avail_after=$(df -Pk "$gocache_dir" | awk 'NR==2 {print int($4 / 1024 / 1024)}')
            echo "INFO $(date +%H:%M) go clean -cache before $short (disk ${avail}G -> ${avail_after}G)"
            if [[ $avail_after =~ ^[0-9]+$ && $avail_after -lt $clean_below ]]; then
                echo "WARN $(date +%H:%M) 清理 Go 缓存后磁盘仍低于 ${clean_below}G（当前 ${avail_after}G）"
            fi
        fi
    fi
    if ! git checkout -q --detach "$c"; then
        echo "FAIL $c checkout：停止，未在错误 HEAD 上运行验证" >&2
        exit 1
    fi
    [[ $(git rev-parse HEAD) == "$c" ]] || { echo "FAIL $c HEAD 不匹配" >&2; exit 1; }
    T=$(tr -d '\r\n' < release/DEFAULT_BUILD_TAGS_OTHERS)
    LDF=$(tr -d '\r\n' < release/LDFLAGS 2>/dev/null || printf '%s' '-checklinkname=0')
    EBPF_TAGS="$T"
    [[ -d protocol/ebpf ]] && EBPF_TAGS=$(append_tag_once "$T" "with_ebpf")
    darwin_pkgs=("./...")
    linux_pkgs=("./...")
    run_build_darwin=1 run_vet_darwin=1 run_vet_linux=1 run_vet_test=1
    if [[ -n $pkgs_arg ]]; then
        IFS=',' read -r -a explicit_pkgs <<<"$pkgs_arg"
        if d_raw=$(resolve_explicit_pkgs_for_target darwin arm64 "$darwin_cgo" "$T" "${explicit_pkgs[@]}"); then
            mapfile -t darwin_pkgs <<<"$d_raw"
            [[ ${#darwin_pkgs[@]} -eq 1 && -z ${darwin_pkgs[0]} ]] && darwin_pkgs=()
        else
            echo "FAIL $c resolve_explicit_pkgs_for_target(darwin) 失败" >&2
            exit 1
        fi
        if l_raw=$(resolve_explicit_pkgs_for_target linux arm64 "0" "$EBPF_TAGS" "${explicit_pkgs[@]}"); then
            mapfile -t linux_pkgs <<<"$l_raw"
            [[ ${#linux_pkgs[@]} -eq 1 && -z ${linux_pkgs[0]} ]] && linux_pkgs=()
        else
            echo "FAIL $c resolve_explicit_pkgs_for_target(linux) 失败" >&2
            exit 1
        fi
        run_vet_darwin=0
        [[ ${#darwin_pkgs[@]} -gt 0 ]] && run_vet_darwin=1
        run_vet_linux=0
        [[ ${#linux_pkgs[@]} -gt 0 ]] && run_vet_linux=1
        run_build_darwin=0
        run_vet_test=0
        for p in "${explicit_pkgs[@]}"; do
            [[ $p == "./cmd/sing-box" || $p == "github.com/sagernet/sing-box/cmd/sing-box" ]] && run_build_darwin=1
            [[ $p == "./test" || $p == "test" ]] && run_vet_test=1
        done
    elif [[ $full_mode -eq 0 && $has_gomod -eq 0 ]]; then
        darwin_pkgs=()
        linux_pkgs=()
        if [[ $has_root_go -eq 1 ]]; then
            if d_raw=$(affected_pkgs_for_target "$c" darwin arm64 "$darwin_cgo" "$T"); then
                mapfile -t darwin_pkgs <<<"$d_raw"
                [[ ${#darwin_pkgs[@]} -eq 1 && -z ${darwin_pkgs[0]} ]] && darwin_pkgs=()
            else
                darwin_pkgs=("__ALL__")
            fi
            if l_raw=$(affected_pkgs_for_target "$c" linux arm64 "0" "$EBPF_TAGS"); then
                mapfile -t linux_pkgs <<<"$l_raw"
                [[ ${#linux_pkgs[@]} -eq 1 && -z ${linux_pkgs[0]} ]] && linux_pkgs=()
            else
                linux_pkgs=("__ALL__")
            fi
        fi
        [[ ${#darwin_pkgs[@]} -eq 1 && ${darwin_pkgs[0]} == "__ALL__" ]] && darwin_pkgs=("./...")
        [[ ${#linux_pkgs[@]} -eq 1 && ${linux_pkgs[0]} == "__ALL__" ]] && linux_pkgs=("./...")
        run_vet_darwin=0
        [[ ${#darwin_pkgs[@]} -gt 0 ]] && run_vet_darwin=1
        run_vet_linux=0
        [[ ${#linux_pkgs[@]} -gt 0 ]] && run_vet_linux=1
        run_build_darwin=0
        run_vet_test=0
        if [[ $run_vet_darwin -eq 1 ]]; then
            for p in "${darwin_pkgs[@]}"; do
                if [[ $p == "./..." || $p == "github.com/sagernet/sing-box/cmd/sing-box" ]]; then
                    run_build_darwin=1
                    break
                fi
            done
        fi
        if [[ $has_test_mod -eq 1 ]]; then
            run_vet_test=1
        elif [[ $has_root_nontest_go -eq 1 && $run_vet_darwin -eq 1 ]]; then
            for p in "${darwin_pkgs[@]}"; do
                if [[ $p == "./..." || ( $p != github.com/sagernet/sing-box/cmd/* && $p != github.com/sagernet/sing-box/experimental/boxdd* ) ]]; then
                    run_vet_test=1
                    break
                fi
            done
        fi
    fi
    commit_fail=0 commit_baseline=0 diagnostics=""
    if [[ $has_gomod -eq 1 && -z $pkgs_arg ]]; then
        check "go mod verify (main)" "" go mod verify
        check "go mod verify (test)" "" bash -c 'cd test && go mod verify'
    fi
    if [[ $run_build_darwin -eq 1 ]]; then
        check "build darwin" "" env GOOS=darwin GOARCH=arm64 CGO_ENABLED="$darwin_cgo" go build -tags "$T" -ldflags "$LDF" -o /dev/null ./cmd/sing-box
    fi
    if [[ $run_vet_darwin -eq 1 ]]; then
        d_base=$(filter_baseline_for_pkgs "$darwin_baseline" "${darwin_pkgs[@]}")
        check "vet darwin" "$d_base" env GOOS=darwin GOARCH=arm64 CGO_ENABLED="$darwin_cgo" go vet -tags "$T" "${darwin_pkgs[@]}"
    fi
    if [[ $run_vet_linux -eq 1 ]]; then
        l_base=$(filter_baseline_for_pkgs "$linux_baseline" "${linux_pkgs[@]}")
        check "vet linux/arm64" "$l_base" env GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go vet -tags "$EBPF_TAGS" "${linux_pkgs[@]}"
    fi
    if [[ $run_vet_test -eq 1 ]]; then
        check "vet test module" "" test_vet
    fi
    if [[ $commit_fail -ne 0 ]]; then
        fail=1
        fail_count=$((fail_count + 1))
        printf 'FAIL %s %s\n' "$c" "$subject"
    elif [[ $commit_baseline -ne 0 ]]; then
        baseline_count=$((baseline_count + 1))
        if [[ -n $pkgs_arg ]]; then
            printf 'BASELINE-PKGS %s %s %s\n' "$c" "$baseline_id" "$subject"
        else
            printf 'BASELINE %s %s %s\n' "$c" "$baseline_id" "$subject"
        fi
    else
        ok_count=$((ok_count + 1))
        if [[ -n $pkgs_arg ]]; then
            printf 'OK-PKGS %s %s\n' "$c" "$subject"
        else
            printf 'OK   %s %s\n' "$c" "$subject"
        fi
    fi
    printf '%s' "$diagnostics"
done
printf 'SUMMARY total=%d ok=%d baseline=%d skip=%d fail=%d cleans=%d\n' \
    "${#commits[@]}" "$ok_count" "$baseline_count" "$skip_count" "$fail_count" "$clean_count"
exit "$fail"
