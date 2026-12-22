#!/usr/bin/env python3
"""Compile gettext .po files into OpenWrt LuCI binary .lmo translation catalogs.

Compatible with OpenWrt luci-base po2lmo / ucode luci.core load_catalog().
"""

from __future__ import annotations

import re
import struct
import sys
from pathlib import Path
from typing import Dict, List, Tuple


def sfh_hash(data: bytes) -> int:
    """Paul Hsieh's SuperFastHash (exact match to OpenWrt lmo sfh_hash)."""
    length = len(data)
    if length <= 0:
        return 0

    h = length & 0xFFFFFFFF
    rem = length & 3
    n = length >> 2
    idx = 0

    for _ in range(n):
        h = (h + (data[idx] | (data[idx + 1] << 8))) & 0xFFFFFFFF
        tmp = (((data[idx + 2] | (data[idx + 3] << 8)) << 11) ^ h) & 0xFFFFFFFF
        h = ((h << 16) ^ tmp) & 0xFFFFFFFF
        h = (h + (h >> 11)) & 0xFFFFFFFF
        idx += 4

    if rem == 3:
        h = (h + (data[idx] | (data[idx + 1] << 8))) & 0xFFFFFFFF
        h = (h ^ ((h << 16) & 0xFFFFFFFF)) & 0xFFFFFFFF
        sb = data[idx + 2] - 256 if data[idx + 2] >= 128 else data[idx + 2]
        h = (h ^ ((sb << 18) & 0xFFFFFFFF)) & 0xFFFFFFFF
        h = (h + (h >> 11)) & 0xFFFFFFFF
    elif rem == 2:
        h = (h + (data[idx] | (data[idx + 1] << 8))) & 0xFFFFFFFF
        h = (h ^ ((h << 11) & 0xFFFFFFFF)) & 0xFFFFFFFF
        h = (h + (h >> 17)) & 0xFFFFFFFF
    elif rem == 1:
        sb = data[idx] - 256 if data[idx] >= 128 else data[idx]
        h = (h + sb) & 0xFFFFFFFF
        h = (h ^ ((h << 10) & 0xFFFFFFFF)) & 0xFFFFFFFF
        h = (h + (h >> 1)) & 0xFFFFFFFF

    h = (h ^ ((h << 3) & 0xFFFFFFFF)) & 0xFFFFFFFF
    h = (h + (h >> 5)) & 0xFFFFFFFF
    h = (h ^ ((h << 4) & 0xFFFFFFFF)) & 0xFFFFFFFF
    h = (h + (h >> 17)) & 0xFFFFFFFF
    h = (h ^ ((h << 25) & 0xFFFFFFFF)) & 0xFFFFFFFF
    h = (h + (h >> 6)) & 0xFFFFFFFF
    return h


def unescape_po(text: str) -> str:
    out: List[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "\\" and i + 1 < n:
            nxt = text[i + 1]
            if nxt == "n":
                out.append("\n")
            elif nxt == "r":
                out.append("\r")
            elif nxt == "t":
                out.append("\t")
            elif nxt == '"':
                out.append('"')
            elif nxt == "\\":
                out.append("\\")
            else:
                out.append(nxt)
            i += 2
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def parse_po(po_path: Path) -> Dict[bytes, bytes]:
    """Parse gettext .po file into {key_bytes: value_bytes}."""
    entries: Dict[bytes, bytes] = {}
    cur_ctx: List[str] = []
    cur_id: List[str] = []
    cur_str: List[str] = []
    has_ctx = False
    mode: str | None = None

    def flush() -> None:
        nonlocal has_ctx
        if cur_id:
            msgid = "".join(cur_id)
            msgstr = "".join(cur_str)
            if msgid and msgstr:
                if has_ctx:
                    key = "".join(cur_ctx) + "\x04" + msgid
                else:
                    key = msgid
                entries[key.encode("utf-8")] = msgstr.encode("utf-8")
        cur_ctx.clear()
        cur_id.clear()
        cur_str.clear()
        has_ctx = False

    str_re = re.compile(r'^(msgctxt|msgid|msgstr)\s+"(.*)"$')

    for raw_line in po_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        m = str_re.match(line)
        if m:
            kw, val = m.group(1), unescape_po(m.group(2))
            if kw in ("msgctxt", "msgid") and mode == "msgstr":
                flush()
            if kw == "msgctxt":
                has_ctx = True
                cur_ctx.append(val)
                mode = "msgctxt"
            elif kw == "msgid":
                cur_id.append(val)
                mode = "msgid"
            elif kw == "msgstr":
                cur_str.append(val)
                mode = "msgstr"
        elif line.startswith('"') and line.endswith('"'):
            val = unescape_po(line[1:-1])
            if mode == "msgctxt":
                cur_ctx.append(val)
            elif mode == "msgid":
                cur_id.append(val)
            elif mode == "msgstr":
                cur_str.append(val)

    flush()
    return entries


def compile_po_to_lmo(po_path: Path, lmo_path: Path) -> int:
    entries = parse_po(po_path)
    payload = bytearray()
    index: List[Tuple[int, int, int, int]] = []

    for key_b, val_b in entries.items():
        key_id = sfh_hash(key_b)
        val_id = sfh_hash(val_b)
        offset = len(payload)
        length = len(val_b)
        payload.extend(val_b)
        pad = (4 - (length % 4)) % 4
        if pad:
            payload.extend(b"\x00" * pad)
        index.append((key_id, val_id, offset, length))

    index.sort(key=lambda item: item[0])
    index_offset = len(payload)

    out = bytearray(payload)
    for key_id, val_id, offset, length in index:
        out.extend(struct.pack(">IIII", key_id, val_id, offset, length))
    out.extend(struct.pack(">I", index_offset))

    lmo_path.parent.mkdir(parents=True, exist_ok=True)
    lmo_path.write_bytes(bytes(out))
    return len(index)


def main(argv: List[str]) -> int:
    if len(argv) != 3:
        sys.stderr.write(f"Usage: {argv[0]} <input.po> <output.lmo>\n")
        return 1
    po_path = Path(argv[1])
    lmo_path = Path(argv[2])
    if not po_path.is_file():
        sys.stderr.write(f"Input PO file not found: {po_path}\n")
        return 1
    count = compile_po_to_lmo(po_path, lmo_path)
    print(f"Compiled {count} translations: {po_path} -> {lmo_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
