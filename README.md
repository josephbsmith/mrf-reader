# mrf-reader

Point it at a hospital's published price file and it tells you what is actually in there.

```bash
python3 mrf_reader.py <url> [--codes 99213,70450] [--limit-mb 8]
```

Standard library only. Python 3.10+. No install step.

Every hospital in the United States is required to publish a machine-readable file of its
standard charges. The requirement says publish. It does not say be consistent. The files run
from a few hundred kilobytes to several gigabytes, and what a URL claims to serve is often not
what it serves.

This reads the first few megabytes of one file and reports what it found. It streams, so a 4 GB
file costs about the same as a 4 MB one.

## What it looks like

A real file, read on 2026-07-15:

```
$ python3 mrf_reader.py https://sjmctx.org/pricetransparency/994785298_StJosephMedicalCenter_standardcharges.csv
{
  "content_type": "text/csv; charset=utf-8",
  "declared_bytes": 328636875,
  "read_bytes": 8388608,
  "truncated": true,
  "container": "plain",
  "format": "csv",
  "detail": {
    "header_row": 3,
    "columns": 603,
    "column_names": ["description", "code|1", "code|1|type", "code|2", ...],
    "file_metadata": {
      "hospital_name": "HSA ST. JOSEPH LLC",
      "last_updated_on": "2024-12-23",
      "version": "2.0.0"
    }
  }
}
```

A 328 MB CSV, 603 columns wide, read in full detail from an 8 MB prefix.

## What the files are like

These are the things that cost time, learned by reading a lot of them.

**The header is not the first row.** The CMS v2 layout is three rows: metadata keys, metadata
values, then the column header. So the first row of that St. Joseph file is not a header, it is
the hospital's name and a legal attestation. Worse, every row is padded to the same width, so
"the widest row is the header" finds nothing. The header is the row that declares
`description`, which CMS requires, and that is what this looks for.

**The extension is not evidence.** A `.csv` URL serving gzip and a `.json` URL serving a zip are
both normal. Container detection here reads magic bytes and reports a mismatch against the URL
rather than trusting either.

**A prefix of a zip is useless.** A zip's central directory is at the end of the file, so you
cannot open one from the first N bytes. A prefix of a gzip stream is different: it is a
truncated stream, and it decompresses to real rows. That asymmetry is why the tool can read the
head of a huge `.gz` but has to say so plainly when it hits a zip it cannot reach the end of.

**Content-Length is frequently absent.** Cedars-Sinai's file declares no length at all. Any
logic that decides "the download finished" by comparing bytes read to bytes promised has no
input on files like that, and a truncated stream that gets recorded as a complete one is a
quiet, durable form of wrong.

**Some published URLs are simply dead.** NYU Langone's file, as listed, returns 403.

## What it does not do

It does not tell you a price.

Reading a rate out of one of these files means knowing which payer and which plan a number
belongs to, and the answer to that lives in columns this tool does not attempt to resolve.
`--codes` counts whether a billing code plausibly appears in what was read. That is a
different, smaller claim than "here is what you would be charged," and the distinction is the
entire point. A number without its payer, its plan, and its provenance is not information.

The counts are also bounded by `--limit-mb`. Zero hits means zero hits in the prefix that was
read, not zero hits in the file.

## Tests

```bash
python3 test_mrf_reader.py
```

Offline. The transport is not mocked, because the interesting failures are real hospitals
serving surprising bytes, and a mock only reproduces what you already thought to expect.

## Context

This is a small standalone tool, written to show the shape of the problem. It is not the
ClearRate pipeline, which is a private project that reads these files continuously at national
scale and has to solve discovery, release certification, and change detection on top of
parsing. Those are the hard parts and none of them are here.

MIT.
