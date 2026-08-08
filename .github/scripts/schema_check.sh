#!/usr/bin/env bash
# 生成 sing-box 配置 schema，与 docs/schema.json 比较。
# 用法: schema_check.sh [sing-box 目录] [--write]
set -euo pipefail

SB=.
WRITE=0
for a in "$@"; do
    case $a in
        --write) WRITE=1 ;;
        *) SB=$a ;;
    esac
done
cd "$SB"
tempdir=$(mktemp -d)
replacement=""
cleanup() {
    rm -rf -- "$tempdir"
    if [[ -n $replacement ]]; then rm -f -- "$replacement"; fi
}
trap cleanup EXIT
out="$tempdir/schema.json"
target=docs/schema.json
TAGS=$(tr -d '\r\n' < release/DEFAULT_BUILD_TAGS_OTHERS)
LDF=$(tr -d '\r\n' < release/LDFLAGS)
if go run -ldflags "$LDF" -tags "$TAGS" ./cmd/sing-box schema -o "$out" >"$tempdir/generate.log" 2>&1; then
    if [[ ! -s $out ]]; then
        echo "SCHEMA-ERROR 生成命令未写出 schema" >&2
        cat "$tempdir/generate.log" >&2
        exit 1
    fi
else
    status=$?
    printf 'SCHEMA-ERROR 生成命令退出 %s\n' "$status" >&2
    cat "$tempdir/generate.log" >&2
    exit "$status"
fi

if cmp -s "$target" "$out"; then
    echo SCHEMA-SAME
elif [[ $WRITE == 1 ]]; then
    replacement=$(mktemp docs/.schema.json.XXXXXX)
    if [[ -f $target ]]; then
        cp -p -- "$target" "$replacement"
        cat "$out" >"$replacement"
    else
        cp -p -- "$out" "$replacement"
    fi
    mv -f -- "$replacement" "$target"
    replacement=""
    echo "SCHEMA-WRITTEN（已用生成结果覆盖 docs/schema.json）"
else
    echo SCHEMA-DIFF
    diff -u -- "$target" "$out" | sed -n '1,40p'
    exit 1
fi
