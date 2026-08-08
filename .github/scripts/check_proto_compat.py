#!/usr/bin/env python3
"""Verify Dashboard started_service.proto is wire-compatible with core daemon/started_service.proto."""

from __future__ import annotations

import re
import sys
from typing import Any


def strip_comments(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.DOTALL)
    text = re.sub(r"//[^\n]*", "", text)
    return text


def parse_proto(text: str) -> dict[str, dict[Any, Any]]:
    cleaned = strip_comments(text)
    rpcs: dict[str, tuple[str, str]] = {}
    fields: dict[tuple[str, int], tuple[str, str]] = {}
    enums: dict[tuple[str, int], str] = {}

    # Stack entries are (kind, name), where kind in {"message", "enum", "service", "oneof", "other"}.
    stack: list[tuple[str, str]] = []
    buf = ""
    i = 0
    n = len(cleaned)

    def current_scope() -> str:
        return ".".join(name for kind, name in stack if kind in ("message", "enum"))

    def current_kind() -> str:
        for kind, _ in reversed(stack):
            if kind in ("message", "enum", "service"):
                return kind
        return ""

    def handle_statement(stmt: str) -> None:
        s = " ".join(stmt.split())
        if not s:
            return
        if s.startswith(("syntax ", "package ", "import ", "option ", "reserved ", "extensions ")):
            return
        kind = current_kind()
        if kind == "service":
            m_rpc = re.match(
                r"^rpc\s+(\w+)\s*\(([^)]+)\)\s*returns\s*\(([^)]+)\)",
                s,
            )
            if m_rpc:
                req = " ".join(m_rpc.group(2).split())
                resp = " ".join(m_rpc.group(3).split())
                rpcs[m_rpc.group(1)] = (req, resp)
            return
        if kind == "enum":
            m_ev = re.match(r"^(\w+)\s*=\s*(-?\d+)(?:\s*\[[^\]]*\])?$", s)
            if m_ev:
                enums[(current_scope(), int(m_ev.group(2)))] = m_ev.group(1)
            return
        if kind == "message":
            m_fld = re.match(
                r"^(?:(repeated|optional)\s+)?(map\s*<[^>]+>|[\w.]+)\s+(\w+)\s*=\s*(\d+)(?:\s*\[[^\]]*\])?$",
                s,
            )
            if m_fld:
                label = m_fld.group(1) or ""
                ftype = re.sub(r"\s*,\s*", ", ", re.sub(r"\s*<\s*", "<", re.sub(r"\s*>", ">", m_fld.group(2))))
                if label == "repeated":
                    ftype = f"repeated {ftype}"
                fields[(current_scope(), int(m_fld.group(4)))] = (ftype, m_fld.group(3))

    while i < n:
        ch = cleaned[i]
        if ch == "{":
            header = " ".join(buf.split())
            buf = ""
            m_rpc_block = re.match(r"^rpc\s+(\w+)\s*\(([^)]+)\)\s*returns\s*\(([^)]+)\)$", header)
            if m_rpc_block and current_kind() == "service":
                handle_statement(header)
                stack.append(("other", m_rpc_block.group(1)))
            else:
                m_blk = re.match(r"^(message|enum|service|oneof)\s+(\w+)$", header)
                if m_blk:
                    stack.append((m_blk.group(1), m_blk.group(2)))
                else:
                    stack.append(("other", header))
        elif ch == "}":
            if buf.strip():
                handle_statement(buf)
            buf = ""
            if stack:
                stack.pop()
        elif ch == ";":
            handle_statement(buf)
            buf = ""
        else:
            buf += ch
        i += 1

    return {"rpcs": rpcs, "fields": fields, "enums": enums}


def check_proto_compat(core_text: str, dash_text: str, channel: str = "") -> tuple[bool, list[str], dict[str, int]]:
    core = parse_proto(core_text)
    dash = parse_proto(dash_text)
    errors: list[str] = []

    if not dash["rpcs"] or not dash["fields"]:
        errors.append("Failed to parse RPCs or fields from dashboard started_service.proto")
        return False, errors, {}

    for name, sig in sorted(dash["rpcs"].items()):
        if name not in core["rpcs"]:
            errors.append(f"Dashboard RPC {name} missing from core started_service.proto")
        elif core["rpcs"][name] != sig:
            errors.append(f"Dashboard RPC {name} signature mismatch: dash={sig} core={core['rpcs'][name]}")

    for key, val in sorted(dash["fields"].items()):
        if key not in core["fields"]:
            errors.append(f"Dashboard field {key[0]}#{key[1]} ({val[0]} {val[1]}) missing from core")
        elif core["fields"][key] != val:
            errors.append(f"Dashboard field {key[0]}#{key[1]} mismatch: dash={val} core={core['fields'][key]}")

    for key, name in sorted(dash["enums"].items()):
        if key not in core["enums"]:
            errors.append(f"Dashboard enum value {key[0]}={key[1]} ({name}) missing from core")
        elif core["enums"][key] != name:
            errors.append(f"Dashboard enum value {key[0]}={key[1]} mismatch: dash={name} core={core['enums'][key]}")

    stats = {
        "rpcs": len(dash["rpcs"]),
        "fields": len(dash["fields"]),
        "enums": len(dash["enums"]),
        "core_rpcs": len(core["rpcs"]),
        "core_fields": len(core["fields"]),
        "core_enums": len(core["enums"]),
    }
    return not errors, errors, stats


def main() -> int:
    if len(sys.argv) < 3:
        print("Usage: check_proto_compat.py <core.proto> <dashboard.proto> [channel]", file=sys.stderr)
        return 2
    core_path, dash_path = sys.argv[1], sys.argv[2]
    channel = sys.argv[3] if len(sys.argv) > 3 else ""
    with open(core_path, encoding="utf-8") as fh:
        core_text = fh.read()
    with open(dash_path, encoding="utf-8") as fh:
        dash_text = fh.read()

    ok, errors, stats = check_proto_compat(core_text, dash_text, channel)
    if not ok:
        for err in errors:
            print(f"FAIL: {err}", file=sys.stderr)
        return 1
    label = f" ({channel})" if channel else ""
    print(
        f"Proto wire-compat OK{label}: verified {stats['rpcs']}/{stats['core_rpcs']} RPCs, "
        f"{stats['fields']}/{stats['core_fields']} message fields, "
        f"{stats['enums']}/{stats['core_enums']} enum values against core."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
