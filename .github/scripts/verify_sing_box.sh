#!/usr/bin/env bash
# sing-box 静态核对：两个模块的 tidy/verify、schema、多平台构建和 vet。
# 用法: verify_sing_box.sh [sing-box 目录] [--group all|modules|linux|android|cross] [--vet-baseline <基线日志目录>] [--strict-clean]
set -uo pipefail

HERE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd) || exit 1
source "$HERE/vet_baseline.sh"

SB=.
GROUP="all"
STRICT_CLEAN=0
baseline_dir=""
if [[ $# -gt 0 && $1 != --* ]]; then
    SB=$1
    shift
fi
while [[ $# -gt 0 ]]; do
    case $1 in
        --group)
            [[ $# -ge 2 ]] || { echo "缺少 --group 参数" >&2; exit 1; }
            GROUP=$2
            shift 2
            ;;
        --vet-baseline)
            [[ $# -ge 2 && -n $2 ]] || { echo "缺少 --vet-baseline 参数" >&2; exit 1; }
            baseline_dir=$2
            shift 2
            ;;
        --strict-clean)
            STRICT_CLEAN=1
            shift
            ;;
        *)
            echo "用法: verify_sing_box.sh [sing-box 目录] [--group all|modules|linux|android|cross] [--vet-baseline <基线日志目录>] [--strict-clean]" >&2
            exit 1
            ;;
    esac
done
case $GROUP in
    all|modules|linux|android|cross) ;;
    *) echo "无效 --group: $GROUP" >&2; exit 1 ;;
esac

linux_baseline=""
if [[ -n $baseline_dir ]]; then
    linux_baseline=$(load_vet_baseline "$baseline_dir/linux-arm64.log") || exit 1
fi
cd "$SB" || exit 1

gocache_dir=$(go env GOCACHE)
if [[ -n $gocache_dir ]]; then
    mkdir -p "$gocache_dir"
    avail=$(df -Pk "$gocache_dir" | awk 'NR==2 {print int($4 / 1024 / 1024)}')
    [[ $avail =~ ^[0-9]+$ && $avail -lt 15 ]] && echo "WARN  磁盘只剩 ${avail}GB（Go 构建缓存 $(du -sh "$gocache_dir" 2>/dev/null | cut -f1)）"
fi

T=$(tr -d '\r\n' < release/DEFAULT_BUILD_TAGS_OTHERS) || exit 1
TW=$(tr -d '\r\n' < release/DEFAULT_BUILD_TAGS_WINDOWS) || exit 1
LDF=$(tr -d '\r\n' < release/LDFLAGS) || exit 1
EBPF=""
[[ -d protocol/ebpf ]] && EBPF=",with_ebpf"
if [[ $(uname -s) == Darwin ]]; then
    DARWIN_CGO="1"
else
    DARWIN_CGO="0"
fi
fail=0

append_tag_once() {
    local current=$1 extra=$2
    case ",$current," in
        *,"$extra",*) printf '%s' "$current" ;;
        *) printf '%s,%s' "$current" "$extra" ;;
    esac
}

run() {
    local name=$1 out status baseline=
    shift
    if [[ ${1:-} == --vet-baseline ]]; then
        baseline=$2
        shift 2
    fi
    if out=$("$@" 2>&1); then
        printf 'ok    %s\n' "$name"
    else
        status=$?
        if matches_vet_baseline "$status" "$baseline" "$out"; then
            print_check_diagnostics "BASELINE $name" "$status" "$out"
        else
            print_check_diagnostics "FAIL  $name" "$status" "$out"
            fail=1
        fi
    fi
}

if [[ $GROUP == all || $GROUP == modules ]]; then
    run "tidy (main)" go mod tidy -diff
    run "tidy (test)" bash -c 'cd test && go mod tidy -diff'
    run "go mod verify (main)" go mod verify
    run "go mod verify (test)" bash -c 'cd test && go mod verify'
    run "schema" "$HERE/schema_check.sh" .
    TEST_TAGS=$(append_tag_once "$T" "with_gvisor")
    run "test module vet" bash -c 'cd test && go vet -tags "$1" .' _ "$TEST_TAGS"
fi

if [[ $GROUP == all || $GROUP == linux ]]; then
    run "go mod download" go mod download
    run "build linux/amd64$EBPF" env GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -tags "$T$EBPF" -ldflags "$LDF" -o /dev/null ./cmd/sing-box
    run "build linux/arm64$EBPF" env GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -tags "$T$EBPF" -ldflags "$LDF" -o /dev/null ./cmd/sing-box
    run "vet linux/arm64" --vet-baseline "$linux_baseline" env GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go vet -tags "$T$EBPF" ./...
fi

if [[ $GROUP == all || $GROUP == android ]]; then
    run "build android/arm64" env GOOS=android GOARCH=arm64 CGO_ENABLED=0 go build -tags "$T" -ldflags "$LDF" -o /dev/null ./cmd/sing-box
    [[ -n $EBPF ]] && run "build android/arm64$EBPF" env GOOS=android GOARCH=arm64 CGO_ENABLED=0 go build -tags "$T$EBPF" -ldflags "$LDF" -o /dev/null ./cmd/sing-box
fi

if [[ $GROUP == all || $GROUP == cross ]]; then
    run "build darwin/arm64" env GOOS=darwin GOARCH=arm64 CGO_ENABLED="$DARWIN_CGO" go build -tags "$T" -ldflags "$LDF" -o /dev/null ./cmd/sing-box
    run "build windows/amd64" env GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -tags "$TW" -ldflags "$LDF" -o /dev/null ./cmd/sing-box
fi

if [[ $STRICT_CLEAN -eq 1 ]]; then
    dirty=$(git status --porcelain)
    if [[ -n $dirty ]]; then
        echo "FAIL  工作区在校验后变脏："
        printf '%s\n' "$dirty"
        fail=1
    fi
else
    [[ -z $(git status --porcelain --untracked-files=normal | grep -v '^ M\|^M ' || true) ]] || {
        echo "注意：工作区出现未跟踪文件（可能是误生成的二进制）："
        git status --porcelain | grep '^??'
    }
fi
exit "$fail"
