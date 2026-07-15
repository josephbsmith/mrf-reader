"""Offline checks for the parts that decide what a file is.

    python3 test_mrf_reader.py

No network, no framework. The transport is not covered here on purpose - it is
urllib, and the interesting failures are real hospitals serving surprising
bytes, which a mock would only pretend to reproduce.
"""

import gzip
import io
import zipfile

from mrf_reader import (
    describe_csv,
    describe_json,
    find_header_row,
    sniff_container,
    sniff_format,
    unwrap,
)

# The CMS v2 shape: metadata keys, metadata values, then the real header.
CMS_CSV = (
    "hospital_name,last_updated_on,version,attestation\n"
    "HSA ST. JOSEPH LLC,2024-12-23,2.0.0,TRUE\n"
    "description,code|1,code|1|type,standard_charge|gross\n"
    "SLEEVE CONNECTOR,1000005S,CDM,1234.50\n"
    "OFFICE VISIT,99213,CPT,210.00\n"
)


def test_header_is_not_the_widest_row():
    rows = [r.split(",") for r in CMS_CSV.strip().splitlines()]
    # Every row is the same width, so width cannot find the header.
    assert len({len(r) for r in rows}) == 1
    assert find_header_row(rows) == 2


def test_header_falls_back_when_no_description():
    assert find_header_row([["a", "b"], ["c", "d"]]) == 0


def test_csv_pulls_metadata_and_real_columns():
    out = describe_csv(CMS_CSV, {"99213"})
    assert out["header_row"] == 3
    assert out["column_names"][0] == "description"
    assert out["file_metadata"]["version"] == "2.0.0"
    assert out["file_metadata"]["hospital_name"] == "HSA ST. JOSEPH LLC"
    assert out["sample_rows_parsed"] == 2
    assert out["code_hits"]["99213"] == 1


def test_code_hits_are_word_bounded():
    # 99213 must not match inside 992130.
    out = describe_csv(CMS_CSV.replace("99213,CPT", "992130,CPT"), {"99213"})
    assert out["code_hits"]["99213"] == 0


def test_container_sniffed_from_bytes_not_extension():
    assert sniff_container(gzip.compress(b"description,code|1\n")) == "gzip"
    assert sniff_container(b"description,code|1\n") == "plain"

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("charges.csv", CMS_CSV)
    assert sniff_container(buf.getvalue()) == "zip"


def test_unwrap_returns_archive_member_name():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("charges.csv", CMS_CSV)
    inner, member = unwrap(buf.getvalue(), "zip")
    assert member == "charges.csv"
    assert inner.decode().startswith("hospital_name")


def test_truncated_archives_yield_nothing_rather_than_raise():
    # A prefix of a zip has no central directory; a prefix of gzip is a
    # truncated stream. Both must report emptiness, not explode.
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("charges.csv", CMS_CSV * 50)
    assert unwrap(buf.getvalue()[:120], "zip") == (b"", None)
    assert unwrap(gzip.compress(CMS_CSV.encode() * 50)[:40], "gzip") == (b"", None)


def test_gzip_prefix_decompresses_to_usable_rows():
    """The point of the whole exercise: read the head of a huge .gz.

    A prefix of a gzip stream is a truncated stream, but it still decompresses
    to real rows. This is why a 4 GB file costs the same as a 4 MB one.
    """
    body = "description,code|1,standard_charge|gross\n" + (
        "OFFICE VISIT,99213,210.00\n" * 20000
    )
    full = gzip.compress(("hospital_name,version\nX,2.0.0\n" + body).encode())
    prefix = full[: len(full) // 4]
    assert len(prefix) < len(full)

    inner, member = unwrap(prefix, "gzip")
    assert member is None
    assert len(inner) > len(prefix)  # it really did expand
    text = inner.decode("utf-8", errors="replace")
    assert sniff_format(text) == "csv"
    assert describe_csv(text, set())["header_row"] == 3


def test_format_sniffing():
    assert sniff_format('  {"hospital_name": "x"}') == "json"
    assert sniff_format("  [1,2]") == "json"
    assert sniff_format("description,code|1\n") == "csv"
    assert sniff_format("   ") == "unknown"


def test_json_prefix_reports_shape_without_valid_json():
    prefix = '{"hospital_name": "X", "version": "2.0.0", "standard_charge_information": [{"desc'
    out = describe_json(prefix, set())
    assert out["parsed"].startswith("prefix only")
    assert "hospital_name" in out["keys_near_start"]
    assert out["first_array_key"] == "standard_charge_information"


def test_json_whole_document_finds_largest_array():
    doc = '{"hospital_name":"X","standard_charge_information":[{"a":1},{"a":2}],"other":[1]}'
    out = describe_json(doc, set())
    assert out["parsed"] == "whole document"
    assert out["largest_array"] == {"key": "standard_charge_information", "items": 2}
    assert out["record_keys"] == ["a"]


if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for t in tests:
        t()
        print(f"ok  {t.__name__}")
    print(f"\n{len(tests)} passed")
