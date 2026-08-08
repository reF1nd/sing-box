#!/usr/bin/env bash

load_vet_baseline() {
    local file=$1 line output notice_count=0
    local diagnostic='^(daemon/managed_service\.go|experimental/libbox/debug\.go|experimental/(desktop|boxdd)/authenticode_windows\.go):[0-9]+:[0-9]+: possible misuse of unsafe\.Pointer$'
    if ! output=$(cat -- "$file"); then
        return 1
    fi
    output=${output//$'\r'/}
    if [[ -z $output ]]; then
        return 0
    fi
    while IFS= read -r line; do
        line=${line//$'\r'/}
        line=${line//\\//}
        case "$line" in
            '# github.com/sagernet/sing-box/daemon'|'# github.com/sagernet/sing-box/experimental/libbox'|'# github.com/sagernet/sing-box/experimental/desktop'|'# github.com/sagernet/sing-box/experimental/boxdd')
                continue ;;
        esac
        if [[ ! $line =~ $diagnostic ]]; then
            printf 'Invalid vet baseline line in %s\n%s\n' "$file" "$line" >&2
            return 1
        fi
        notice_count=$((notice_count + 1))
    done <<<"$output"
    if [[ $notice_count -eq 0 ]]; then
        printf 'Vet baseline contains no diagnostics in %s\n' "$file" >&2
        return 1
    fi
    printf '%s' "$output"
}

# 仅忽略已知包头、模块下载进度提示、诊断的位置、路径分隔符/CRLF 和打印顺序。保留每行诊断以及重复次数。
normalize_vet_output() {
    tr -d '\r' <<<"$1" | sed -E \
        -e 's|\\|/|g' \
        -e '/^go: downloading /d' \
        -e '/^# github\.com\/sagernet\/sing-box\/(daemon|experimental\/libbox|experimental\/desktop|experimental\/boxdd)$/d' \
        -e 's/^([^:]+):[0-9]+:[0-9]+: /\1:0:0: /' | LC_ALL=C sort
}

matches_vet_baseline() {
    local expected actual
    [[ $1 == 1 && -n $2 && -n $3 ]] || return 1
    expected=$(normalize_vet_output "$2") || return 1
    actual=$(normalize_vet_output "$3") || return 1
    [[ -n $expected && $actual == "$expected" ]]
}

print_check_diagnostics() {
    local name=$1 status=$2 output=$3
    printf '%s (exit %s)\n' "$name" "$status"
    printf '%s\n' "${output:-（无诊断输出）}" | sed 's/^/      /'
}
