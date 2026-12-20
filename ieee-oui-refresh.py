#!/usr/bin/env python3
"""Refresh the LanApp MAC/OUI lookup table from IEEE registries.

Pulls all three IEEE assignment registries (MA-L 24-bit, MA-M 28-bit,
MA-S 36-bit) and writes a single flat TSV:  <PREFIX>\t<VENDOR>

IEEE reuses the same URL family for every release, so this always fetches
current data -- the OS packages (ieee-data, nmap-mac-prefixes) ship a
snapshot that goes stale the day it is packaged.

Usage:  ieee-oui-refresh.py [--out /opt/lanapp/lanapp_data/oui.tsv] [--quiet]
Exit 0 on success, 1 on failure (and leaves the previous table untouched).
"""
import argparse
import csv
import io
import os
import sys
import tempfile
import urllib.request

SOURCES = (
    ("https://standards-oui.ieee.org/oui/oui.csv", 6),    # MA-L
    ("https://standards-oui.ieee.org/oui28/mam.csv", 7),   # MA-M
    ("https://standards-oui.ieee.org/oui36/oui36.csv", 9),  # MA-S
)
DEFAULT_OUT = "/opt/lanapp/lanapp_data/oui.tsv"
UA = "lanapp-oui-refresh/1.0 (+homelab)"


def fetch(url, timeout=90):
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read().decode("utf-8", "replace")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=DEFAULT_OUT)
    ap.add_argument("--quiet", action="store_true")
    a = ap.parse_args()

    table = {}
    for url, plen in SOURCES:
        try:
            body = fetch(url)
        except Exception as e:
            print(f"ERROR {url}: {e}", file=sys.stderr)
            return 1
        n = 0
        for row in csv.DictReader(io.StringIO(body)):
            pfx = (row.get("Assignment") or "").strip().upper()
            org = (row.get("Organization Name") or "").strip()
            if len(pfx) == plen and org:
                table[pfx] = org.replace("\t", " ")
                n += 1
        if not a.quiet:
            print(f"{url.rsplit('/', 1)[-1]}: {n} assignments")
        if n < 1000:  # short read / error page -> do not overwrite good data
            print(f"ERROR {url}: only {n} rows, refusing to write", file=sys.stderr)
            return 1

    if len(table) < 40000:
        print(f"ERROR merged table only {len(table)} entries, refusing to write",
              file=sys.stderr)
        return 1

    out = a.out
    os.makedirs(os.path.dirname(out) or ".", exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(out) or ".", prefix=".oui.")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            for pfx in sorted(table):
                fh.write(f"{pfx}\t{table[pfx]}\n")
        os.chmod(tmp, 0o644)
        os.replace(tmp, out)  # atomic: readers never see a partial file
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise

    if not a.quiet:
        print(f"wrote {out}: {len(table)} prefixes, {os.path.getsize(out)} bytes")
    return 0


if __name__ == "__main__":
    sys.exit(main())