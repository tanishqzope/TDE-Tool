"""Data inspection, multi-mode diffing, and performance benchmarking."""

from __future__ import annotations

import collections
import difflib
import json
import math
import sys
import time
from typing import Any, Dict, List, Optional, Tuple

from tde.codecs import decode_bytes, detect_encoding, detect_magic, encode_bytes
from tde.compression import compress_bytes, decompress_bytes
from tde.hashing import hash_bytes, verify_digest
from tde.ui import TdeError, bold, cyan, dim, format_bytes, green, red, render_table, yellow


# ── Data Inspection ─────────────────────────────────────────────────────────

def _shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = collections.Counter(data)
    total = len(data)
    entropy = 0.0
    for count in counts.values():
        p = count / total
        entropy -= p * math.log2(p)
    return entropy


def _entropy_label(entropy: float) -> str:
    if entropy < 1.5:
        return "Very Low (highly repetitive)"
    if entropy < 4.5:
        return "Low-Medium (natural text / structured)"
    if entropy < 6.8:
        return "Medium-High (dense text / compiled code)"
    return "High (compressed, encrypted, or random)"


def render_hexdump(data: bytes, *, max_bytes: int = 256, width: int = 16) -> str:
    """Render a classic offset | hex | ASCII dump."""
    view = data if max_bytes <= 0 else data[:max_bytes]
    lines: List[str] = []
    for offset in range(0, len(view), width):
        chunk = view[offset : offset + width]
        hex_left = " ".join(f"{b:02x}" for b in chunk[:8])
        hex_right = " ".join(f"{b:02x}" for b in chunk[8:])
        hex_col = f"{hex_left:<23}  {hex_right:<23}".rstrip()
        ascii_col = "".join(chr(b) if 32 <= b <= 126 else "." for b in chunk)
        lines.append(f"{offset:08x}  {hex_col:<48}  |{ascii_col}|")
    if 0 < max_bytes < len(data):
        lines.append(f"... ({len(data) - max_bytes} more bytes omitted; pass --head 0 for full dump)")
    return "\n".join(lines)


def inspect_data(payload: bytes, *, hexdump: bool = False, head: int = 256) -> Dict[str, Any]:
    """Analyze bytes for entropy, charset, magic headers, frequencies, and hashes."""
    size = len(payload)
    entropy = round(_shannon_entropy(payload), 4)

    bom = None
    if payload.startswith(b"\xef\xbb\xbf"):
        bom = "UTF-8 BOM"
    elif payload.startswith(b"\xff\xfe"):
        bom = "UTF-16 LE BOM"
    elif payload.startswith(b"\xfe\xff"):
        bom = "UTF-16 BE BOM"

    is_ascii = all(b < 128 for b in payload)
    try:
        decoded_text = payload.decode("utf-8")
        is_utf8 = True
        char_count = len(decoded_text)
        line_count = len(decoded_text.splitlines()) if decoded_text else 0
    except UnicodeDecodeError:
        is_utf8 = False
        char_count = None
        line_count = payload.count(b"\n") + (1 if payload and not payload.endswith(b"\n") else 0)

    printable = sum(1 for b in payload if 32 <= b <= 126)
    whitespace = sum(1 for b in payload if b in (9, 10, 13, 32))
    control = sum(1 for b in payload if b < 32 and b not in (9, 10, 13))
    high_bytes = sum(1 for b in payload if b >= 128)
    null_bytes = payload.count(0)

    def _pct(n: int) -> float:
        return round((n / size) * 100.0, 2) if size else 0.0

    freq = collections.Counter(payload).most_common(6)
    top_bytes = [
        {
            "byte": f"0x{b:02x}",
            "char": chr(b) if 32 <= b <= 126 else ".",
            "count": cnt,
            "percent": _pct(cnt),
        }
        for b, cnt in freq
    ]

    magic = detect_magic(payload)
    detections = [
        {"format": c.format_name, "confidence": round(c.confidence, 2), "reason": c.reason}
        for c in detect_encoding(payload)[:3]
    ]

    if is_ascii and control == 0:
        charset = "ASCII text"
    elif is_utf8:
        charset = "UTF-8 text"
    else:
        charset = "Binary"

    report: Dict[str, Any] = {
        "size_bytes": size,
        "size_human": format_bytes(size),
        "charset": charset,
        "bom": bom,
        "is_ascii": is_ascii,
        "is_utf8": is_utf8,
        "char_count": char_count,
        "line_count": line_count,
        "shannon_entropy": entropy,
        "entropy_assessment": _entropy_label(entropy),
        "magic": magic,
        "byte_breakdown": {
            "printable_pct": _pct(printable),
            "whitespace_pct": _pct(whitespace),
            "control_pct": _pct(control),
            "high_byte_pct": _pct(high_bytes),
            "null_bytes": null_bytes,
        },
        "top_bytes": top_bytes,
        "detected_formats": detections,
        "digests": {
            "crc32": hash_bytes(payload, "crc32"),
            "md5": hash_bytes(payload, "md5"),
            "sha256": hash_bytes(payload, "sha256"),
        },
    }
    if hexdump:
        report["hexdump"] = render_hexdump(payload, max_bytes=head)
    return report


def format_inspect_report(report: Dict[str, Any], *, stream: Optional[object] = None) -> str:
    target = stream if stream is not None else sys.stdout
    lines: List[str] = [bold(cyan("=== Data Inspection ===", stream=target), stream=target)]
    lines.append(f"  Size       : {report['size_bytes']} bytes ({report['size_human']})")
    lines.append(f"  Encoding   : {report['charset']}" + (f" ({report['bom']})" if report["bom"] else ""))
    if report["char_count"] is not None:
        lines.append(f"  Text Stats : {report['char_count']} chars, {report['line_count']} lines")
    else:
        lines.append(f"  Lines      : {report['line_count']} (binary)")
    lines.append(f"  Entropy    : {report['shannon_entropy']:.4f} bits/byte — {report['entropy_assessment']}")
    if report["magic"]:
        lines.append(f"  Magic Type : {green(report['magic'], stream=target)}")

    bd = report["byte_breakdown"]
    lines.append(
        f"  Byte Mix   : printable {bd['printable_pct']}%, whitespace {bd['whitespace_pct']}%, "
        f"control {bd['control_pct']}%, high-bit {bd['high_byte_pct']}%, nulls {bd['null_bytes']}"
    )

    if report["top_bytes"]:
        top_str = ", ".join(f"{item['byte']}({item['char']})×{item['count']}" for item in report["top_bytes"])
        lines.append(f"  Top Bytes  : {top_str}")

    if report["detected_formats"]:
        lines.append("")
        lines.append(bold(cyan("=== Format Hints ===", stream=target), stream=target))
        for hint in report["detected_formats"]:
            lines.append(f"  • {hint['format']:<14} ({int(hint['confidence'] * 100):>2}%) — {hint['reason']}")

    dig = report["digests"]
    lines.append("")
    lines.append(bold(cyan("=== Quick Digests ===", stream=target), stream=target))
    lines.append(f"  CRC32      : {dig['crc32']}")
    lines.append(f"  MD5        : {dig['md5']}")
    lines.append(f"  SHA-256    : {dig['sha256']}")

    if "hexdump" in report:
        lines.append("")
        lines.append(bold(cyan("=== Hex Dump ===", stream=target), stream=target))
        lines.append(report["hexdump"])

    return "\n".join(lines)


# ── Diff Mode ───────────────────────────────────────────────────────────────

def _json_diff_walk(left: Any, right: Any, path: str = "$") -> List[Dict[str, Any]]:
    diffs: List[Dict[str, Any]] = []
    if type(left) is not type(right):
        diffs.append({"path": path, "kind": "type_changed", "left": left, "right": right})
        return diffs
    if isinstance(left, dict):
        all_keys = sorted(set(left.keys()) | set(right.keys()))
        for key in all_keys:
            sub = f"{path}.{key}"
            if key not in left:
                diffs.append({"path": sub, "kind": "added", "right": right[key]})
            elif key not in right:
                diffs.append({"path": sub, "kind": "removed", "left": left[key]})
            else:
                diffs.extend(_json_diff_walk(left[key], right[key], sub))
        return diffs
    if isinstance(left, list):
        max_len = max(len(left), len(right))
        for idx in range(max_len):
            sub = f"{path}[{idx}]"
            if idx >= len(left):
                diffs.append({"path": sub, "kind": "added", "right": right[idx]})
            elif idx >= len(right):
                diffs.append({"path": sub, "kind": "removed", "left": left[idx]})
            else:
                diffs.extend(_json_diff_walk(left[idx], right[idx], sub))
        return diffs
    if left != right:
        diffs.append({"path": path, "kind": "changed", "left": left, "right": right})
    return diffs


def _hex_diff(left: bytes, right: bytes, *, stream: Optional[object] = None) -> Tuple[str, int]:
    target = stream if stream is not None else sys.stdout
    max_len = max(len(left), len(right))
    diff_offsets = 0
    lines: List[str] = []
    width = 16

    for offset in range(0, max_len, width):
        l_chunk = left[offset : offset + width]
        r_chunk = right[offset : offset + width]
        row_diff = l_chunk != r_chunk
        l_cells: List[str] = []
        r_cells: List[str] = []
        for i in range(width):
            lb = f"{l_chunk[i]:02x}" if i < len(l_chunk) else "--"
            rb = f"{r_chunk[i]:02x}" if i < len(r_chunk) else "--"
            if lb != rb:
                diff_offsets += 1
                l_cells.append(red(lb, stream=target))
                r_cells.append(green(rb, stream=target))
            else:
                l_cells.append(lb)
                r_cells.append(rb)
        if row_diff:
            lines.append(f"{offset:08x}  {' '.join(l_cells)}  |  {' '.join(r_cells)}")

    if not lines:
        return "Binary payloads are identical.", 0
    header = f"Differing byte positions: {diff_offsets} (left={len(left)} B, right={len(right)} B)\n"
    return header + "\n".join(lines), diff_offsets


def diff_data(
    left: bytes,
    right: bytes,
    *,
    mode: str = "auto",
    decode_fmt: Optional[str] = None,
    hash_algo: Optional[str] = None,
    compare_digest: bool = False,
    label_left: str = "left",
    label_right: str = "right",
    stream: Optional[object] = None,
) -> Dict[str, Any]:
    """Compare *left* and *right* using text, hex, structural JSON, or hash mode."""
    target = stream if stream is not None else sys.stdout

    if decode_fmt:
        left = decode_bytes(left, fmt=decode_fmt)
        right = decode_bytes(right, fmt=decode_fmt)

    if hash_algo:
        left_hex = hash_bytes(left, algo=hash_algo)
        if compare_digest:
            right_hex = right.decode("utf-8", errors="replace").strip().lower()
            matched = verify_digest(left_hex, right_hex)
        else:
            right_hex = hash_bytes(right, algo=hash_algo)
            matched = verify_digest(left_hex, right_hex)
        text = (
            f"Algorithm : {hash_algo}\n"
            f"Left      : {left_hex}\n"
            f"Right     : {right_hex}\n"
            f"Result    : {'MATCH' if matched else 'MISMATCH'}"
        )
        return {
            "identical": matched,
            "mode": "hash",
            "left_digest": left_hex,
            "right_digest": right_hex,
            "diff_text": text,
        }

    chosen = mode.lower()
    if chosen == "auto":
        try:
            left.decode("utf-8")
            right.decode("utf-8")
            chosen = "text"
        except UnicodeDecodeError:
            chosen = "hex"

    if chosen == "json":
        try:
            l_obj = json.loads(left.decode("utf-8"))
            r_obj = json.loads(right.decode("utf-8"))
        except Exception as exc:
            raise TdeError(f"JSON diff requires valid JSON inputs: {exc}")
        changes = _json_diff_walk(l_obj, r_obj)
        if not changes:
            return {"identical": True, "mode": "json", "changes": [], "diff_text": "JSON structures are identical."}
        lines: List[str] = []
        for item in changes:
            kind = item["kind"]
            if kind == "added":
                lines.append(green(f"+ {item['path']}: {json.dumps(item['right'])}", stream=target))
            elif kind == "removed":
                lines.append(red(f"- {item['path']}: {json.dumps(item['left'])}", stream=target))
            else:
                lines.append(yellow(f"~ {item['path']}: {json.dumps(item['left'])} -> {json.dumps(item['right'])}", stream=target))
        return {"identical": False, "mode": "json", "changes": changes, "diff_text": "\n".join(lines)}

    if chosen == "hex":
        identical = left == right
        diff_text, diff_count = _hex_diff(left, right, stream=target)
        return {
            "identical": identical,
            "mode": "hex",
            "differing_bytes": diff_count,
            "diff_text": diff_text,
        }

    if chosen == "text":
        l_text = left.decode("utf-8", errors="replace").splitlines(keepends=True)
        r_text = right.decode("utf-8", errors="replace").splitlines(keepends=True)
        if l_text == r_text:
            return {"identical": True, "mode": "text", "diff_text": "Inputs are identical."}
        raw_diff = list(difflib.unified_diff(l_text, r_text, fromfile=label_left, tofile=label_right))
        colored: List[str] = []
        for line in raw_diff:
            stripped = line.rstrip("\r\n")
            if line.startswith(("+++", "---")):
                colored.append(bold(stripped, stream=target))
            elif line.startswith("+"):
                colored.append(green(stripped, stream=target))
            elif line.startswith("-"):
                colored.append(red(stripped, stream=target))
            elif line.startswith("@@"):
                colored.append(cyan(stripped, stream=target))
            else:
                colored.append(stripped)
        return {"identical": False, "mode": "text", "diff_text": "\n".join(colored)}

    raise TdeError(f"Unknown diff mode '{mode}'. Choose from: auto, text, hex, json")


# ── Benchmark Mode ──────────────────────────────────────────────────────────

def _measure(fn, payload: bytes, iterations: int) -> Dict[str, float]:
    # Warm-up run
    fn(payload)
    timings: List[float] = []
    for _ in range(iterations):
        t0 = time.perf_counter()
        fn(payload)
        t1 = time.perf_counter()
        timings.append(max(t1 - t0, 1e-9))

    timings_sorted = sorted(timings)
    avg_s = sum(timings) / len(timings)
    min_s = timings_sorted[0]
    p95_idx = min(len(timings_sorted) - 1, int(0.95 * len(timings_sorted)))
    p95_s = timings_sorted[p95_idx]
    mb = len(payload) / (1024.0 * 1024.0)
    mb_per_s = mb / avg_s
    ops_per_s = 1.0 / avg_s
    return {
        "avg_ms": round(avg_s * 1000.0, 3),
        "min_ms": round(min_s * 1000.0, 3),
        "p95_ms": round(p95_s * 1000.0, 3),
        "mb_per_s": round(mb_per_s, 2),
        "ops_per_s": round(ops_per_s, 1),
    }


def run_benchmark(
    *,
    size_bytes: int = 262144,
    iterations: int = 10,
    category: str = "all",
    filter_name: Optional[str] = None,
) -> Dict[str, Any]:
    """Benchmark TDE codecs, hashing, and compression engines."""
    if size_bytes <= 0:
        raise TdeError("--size must be positive.")
    if iterations <= 0:
        raise TdeError("--iterations must be positive.")

    # Realistic text-like compressible buffer for fair compression benchmarks
    sample_block = b'{"user":"alice","role":"admin","token":"eyJhbGciOiJIUzI1NiJ9","ok":true}\n'
    repeats = (size_bytes // len(sample_block)) + 1
    payload = (sample_block * repeats)[:size_bytes]

    rows: List[Dict[str, Any]] = []
    cat = category.lower()
    flt = filter_name.lower() if filter_name else None

    def _keep(name: str, group: str) -> bool:
        if cat != "all" and cat != group:
            return False
        if flt and flt not in name.lower():
            return False
        return True

    if cat in ("all", "codecs"):
        for fmt in ("base64", "base64url", "hex", "base32", "base85", "ascii85"):
            op_enc = f"encode:{fmt}"
            if _keep(op_enc, "codecs"):
                stats = _measure(lambda d, f=fmt: encode_bytes(d, fmt=f), payload, iterations)
                rows.append({"group": "codecs", "operation": op_enc, **stats})
            encoded = encode_bytes(payload, fmt=fmt)
            op_dec = f"decode:{fmt}"
            if _keep(op_dec, "codecs"):
                stats = _measure(lambda d, f=fmt: decode_bytes(d, fmt=f), encoded, iterations)
                rows.append({"group": "codecs", "operation": op_dec, **stats})

    if cat in ("all", "hash"):
        for algo in ("md5", "sha1", "sha256", "sha512", "sha3_256", "blake2b", "blake2s", "crc32"):
            op_name = f"hash:{algo}"
            if _keep(op_name, "hash"):
                stats = _measure(lambda d, a=algo: hash_bytes(d, algo=a), payload, iterations)
                rows.append({"group": "hash", "operation": op_name, **stats})

    if cat in ("all", "compress"):
        for algo in ("gzip", "zlib", "deflate", "bz2", "lzma"):
            op_c = f"compress:{algo}"
            if _keep(op_c, "compress"):
                stats = _measure(lambda d, a=algo: compress_bytes(d, algo=a), payload, iterations)
                rows.append({"group": "compress", "operation": op_c, **stats})
            compressed = compress_bytes(payload, algo=algo)
            op_d = f"decompress:{algo}"
            if _keep(op_d, "compress"):
                stats = _measure(lambda d, a=algo: decompress_bytes(d, algo=a), compressed, iterations)
                rows.append({"group": "compress", "operation": op_d, **stats})

    if not rows:
        raise TdeError("No benchmark operations matched the selected category/filter.")

    return {
        "size_bytes": size_bytes,
        "size_human": format_bytes(size_bytes),
        "iterations": iterations,
        "results": rows,
    }


def format_benchmark_report(bench: Dict[str, Any], *, stream: Optional[object] = None) -> str:
    target = stream if stream is not None else sys.stdout
    rows = bench["results"]
    max_mb = max((r["mb_per_s"] for r in rows), default=1.0) or 1.0

    table_rows = []
    for r in rows:
        bar_len = max(1, int((r["mb_per_s"] / max_mb) * 16))
        bar = "#" * bar_len
        table_rows.append(
            [
                r["operation"],
                f"{r['avg_ms']:.3f} ms",
                f"{r['p95_ms']:.3f} ms",
                f"{r['mb_per_s']:.2f} MB/s",
                f"{r['ops_per_s']:.1f} ops/s",
                bar,
            ]
        )

    header = bold(
        cyan(
            f"TDE Benchmark — payload {bench['size_human']} × {bench['iterations']} iterations",
            stream=target,
        ),
        stream=target,
    )
    table = render_table(
        ("Operation", "Avg", "P95", "Throughput", "Rate", "Chart"),
        table_rows,
        stream=target,
    )
    return f"{header}\n\n{table}"
