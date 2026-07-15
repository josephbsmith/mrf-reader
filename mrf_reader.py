"""Read a hospital price-transparency file and report what is actually in it.

Hospitals are required to publish a machine-readable file of their standard
charges. The requirement says publish; it does not say be consistent. The files
range from a few hundred kilobytes to several gigabytes, and what a URL claims
to serve is frequently not what it serves.

This reads the first few megabytes of one file and reports what it found. It
streams, so a 4 GB file costs the same as a 4 MB one. Standard library only.

    python3 mrf_reader.py <url> [--codes 99213,70450] [--limit-mb 8]
"""

from __future__ import annotations

import argparse
import csv
import gzip
import io
import json
import re
import sys
import urllib.request
import zipfile
import zlib

UA = "mrf-reader (+https://github.com/josephbsmith/mrf-reader)"
DEFAULT_LIMIT_MB = 8


# ---- transport -------------------------------------------------------------

def fetch(url: str, limit_bytes: int) -> tuple[bytes, dict]:
    """Return (first limit_bytes of body, facts about the response)."""
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=60) as r:
        declared = r.headers.get("Content-Length")
        facts = {
            "http_status": r.status,
            "content_type": r.headers.get("Content-Type") or "(none)",
            "content_encoding": r.headers.get("Content-Encoding") or "(none)",
            "declared_bytes": int(declared) if declared and declared.isdigit() else None,
            "final_url": r.url,
        }
        body = r.read(limit_bytes)
    facts["read_bytes"] = len(body)
    facts["truncated"] = facts["declared_bytes"] is None or len(body) < facts["declared_bytes"]
    return body, facts


# ---- what is this actually? ------------------------------------------------

def sniff_container(body: bytes) -> str:
    """gzip / zip / plain, from magic bytes. The extension is not evidence."""
    if body[:2] == b"\x1f\x8b":
        return "gzip"
    if body[:2] in (b"PK",):
        return "zip"
    return "plain"


def unwrap(body: bytes, container: str) -> tuple[bytes, str | None]:
    """Return (inner bytes, name of inner member if there was one)."""
    if container == "gzip":
        # A truncated stream is normal here - we only fetched a prefix.
        # decompressobj, not gzip.decompress: we hold a prefix, and a prefix of
        # a gzip stream is a truncated stream. decompress() rejects it outright.
        d = zlib.decompressobj(zlib.MAX_WBITS | 16)
        try:
            return d.decompress(body), None
        except (OSError, EOFError, zlib.error):
            return b"", None
    if container == "zip":
        try:
            zf = zipfile.ZipFile(io.BytesIO(body))
        except zipfile.BadZipFile:
            # Central directory lives at the end; a prefix cannot be opened.
            return b"", None
        name = zf.namelist()[0] if zf.namelist() else None
        return (zf.read(name) if name else b""), name
    return body, None


def sniff_format(text: str) -> str:
    head = text.lstrip()[:1]
    if head in ("{", "["):
        return "json"
    if text.strip():
        return "csv"
    return "unknown"


# ---- readers ---------------------------------------------------------------

def find_header_row(rows: list[list[str]]) -> int:
    """Index of the real column header.

    The CMS v2 layout is three rows: metadata keys, metadata values, then the
    actual header - and every row is padded to the same width, so "the widest
    row" finds nothing. The header is the row that declares `description`,
    which CMS requires. Fall back to the first row if no such row exists.
    """
    for i, row in enumerate(rows[:20]):
        cells = {c.strip().lower() for c in row}
        if "description" in cells:
            return i
    return 0


def describe_csv(text: str, codes: set[str]) -> dict:
    rows = list(csv.reader(text.splitlines()[:400]))
    if not rows:
        return {"note": "no rows parsed"}

    header_i = find_header_row(rows)
    header = rows[header_i]
    body = [r for r in rows[header_i + 1:] if len(r) == len(header)]

    out = {
        "header_row": header_i + 1,
        "columns": len(header),
        "column_names": [c for c in header if c.strip()][:12],
        "sample_rows_parsed": len(body),
    }
    # Rows above the header are CMS file metadata: key row, then value row.
    if header_i >= 2:
        meta = dict(zip(rows[0], rows[1]))
        out["file_metadata"] = {
            k.strip(): v.strip()
            for k, v in list(meta.items())[:6]
            if k.strip() and v.strip()
        }
    if codes:
        out["code_hits"] = code_hits(text, codes)
    return out


def describe_json(text: str, codes: set[str]) -> dict:
    """Report shape without requiring the whole document to parse.

    A prefix of a multi-gigabyte file is not valid JSON. So: try a real parse,
    and if that fails (it usually does) fall back to reporting what the prefix
    reveals.
    """
    try:
        doc = json.loads(text)
    except json.JSONDecodeError:
        return describe_json_prefix(text, codes)

    out = {"parsed": "whole document"}
    if isinstance(doc, dict):
        out["top_level_keys"] = list(doc.keys())[:12]
        arrays = [(k, len(v)) for k, v in doc.items() if isinstance(v, list)]
        if arrays:
            k, n = max(arrays, key=lambda kv: kv[1])
            out["largest_array"] = {"key": k, "items": n}
            if doc[k] and isinstance(doc[k][0], dict):
                out["record_keys"] = list(doc[k][0].keys())[:12]
    elif isinstance(doc, list):
        out["top_level"] = f"array of {len(doc)}"
    if codes:
        out["code_hits"] = code_hits(text, codes)
    return out


def describe_json_prefix(text: str, codes: set[str]) -> dict:
    out = {"parsed": "prefix only (file exceeds the byte limit)"}
    # Top-level keys appear before the first big nested array.
    keys = re.findall(r'"([A-Za-z_][A-Za-z0-9_ ]{1,40})"\s*:', text[:4000])
    if keys:
        out["keys_near_start"] = list(dict.fromkeys(keys))[:12]
    m = re.search(r'"([A-Za-z_][A-Za-z0-9_]{1,40})"\s*:\s*\[', text)
    if m:
        out["first_array_key"] = m.group(1)
    if codes:
        out["code_hits"] = code_hits(text, codes)
    return out


def code_hits(text: str, codes: set[str]) -> dict:
    """Count occurrences of each billing code in what we read.

    Substring counting, deliberately. This answers "is this code plausibly in
    this file", not "here is the rate" - extracting a rate means knowing which
    payer and plan the number belongs to, which a prefix cannot tell you.
    """
    return {c: len(re.findall(rf"\b{re.escape(c)}\b", text)) for c in sorted(codes)}


# ---- report ----------------------------------------------------------------

def read_mrf(url: str, codes: set[str], limit_mb: int) -> dict:
    body, facts = fetch(url, limit_mb * 1024 * 1024)
    container = sniff_container(body)
    inner, member = unwrap(body, container)

    report = dict(facts)
    report["container"] = container
    if member:
        report["archive_member"] = member

    # A .csv URL serving gzip, or a .json URL serving a zip, is common enough
    # to be worth naming rather than silently handling.
    claimed = "gzip" if url.endswith(".gz") else "zip" if url.endswith(".zip") else "plain"
    if claimed != container:
        report["container_mismatch"] = f"url suggests {claimed}, bytes say {container}"

    if not inner:
        report["format"] = "undetermined"
        report["note"] = (
            f"{container} could not be opened from a {limit_mb} MB prefix. "
            "Raise --limit-mb or download the file."
        )
        return report

    text = inner.decode("utf-8", errors="replace")
    fmt = sniff_format(text)
    report["format"] = fmt
    report["detail"] = (
        describe_csv(text, codes) if fmt == "csv"
        else describe_json(text, codes) if fmt == "json"
        else {}
    )
    return report


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("url")
    p.add_argument("--codes", default="", help="comma-separated billing codes to look for")
    p.add_argument("--limit-mb", type=int, default=DEFAULT_LIMIT_MB)
    a = p.parse_args(argv)

    codes = {c.strip() for c in a.codes.split(",") if c.strip()}
    try:
        report = read_mrf(a.url, codes, a.limit_mb)
    except Exception as e:  # noqa: BLE001 - the point is to report, not raise
        print(json.dumps({"url": a.url, "error": f"{type(e).__name__}: {e}"}, indent=2))
        return 1
    print(json.dumps({"url": a.url, **report}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
