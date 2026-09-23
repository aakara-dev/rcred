#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
@File           :   cred_import.py
@Date           :   Sep 23, 2026 02:05:56
@Author         :   Aakara
@MailTo         :   aakara.dev@gmail.com
@Project        :   lib
"""

"""One-time import of a plaintext CSV into the gopass store.

Columns: ``path``, ``password`` and any number of metadata columns, which are
written as ``key: value`` lines. Secrets are passed to gopass on stdin only.
"""

import argparse
import csv
import logging
import subprocess
import sys
from pathlib import Path

logger = logging.getLogger(__name__)

REQUIRED = ("path", "password")


def existing_paths() -> set[str]:
    out = subprocess.run(
        ["gopass", "ls", "--flat"], check=True, capture_output=True, text=True
    )
    return set(out.stdout.split())


def build_body(row: dict[str, str]) -> str:
    lines = [row["password"]]
    for key, value in row.items():
        if key in REQUIRED or not value or not value.strip():
            continue
        lines.append(f"{key.strip()}: {value.strip()}")
    return "\n".join(lines) + "\n"


def import_csv(src: Path, force: bool) -> int:
    have = existing_paths()
    imported = skipped = failed = 0
    with src.open(newline="", encoding="utf-8-sig") as fh:
        reader = csv.DictReader(fh)
        missing = [c for c in REQUIRED if c not in (reader.fieldnames or [])]
        if missing:
            logger.error("csv missing required columns=%s", ",".join(missing))
            return 2
        for lineno, row in enumerate(reader, start=2):
            path = (row.get("path") or "").strip().strip("/")
            if not path or not row.get("password"):
                logger.warning("line=%d skipped reason=empty path or password", lineno)
                skipped += 1
                continue
            if path in have and not force:
                logger.warning("line=%d path=%s skipped reason=exists", lineno, path)
                skipped += 1
                continue
            cmd = ["gopass", "insert", "--multiline", "--force", path]
            try:
                subprocess.run(
                    cmd,
                    input=build_body(row),
                    text=True,
                    check=True,
                    capture_output=True,
                )
            except subprocess.CalledProcessError:
                logger.exception("line=%d path=%s insert failed", lineno, path)
                failed += 1
                continue
            logger.debug("line=%d path=%s imported", lineno, path)
            imported += 1
    logger.info("imported=%d skipped=%d failed=%d", imported, skipped, failed)
    return 1 if failed else 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Import a plaintext CSV (path,password,...) into gopass.")
    parser.add_argument("csv", type=Path)
    parser.add_argument("--force", action="store_true", help="overwrite existing paths")
    args = parser.parse_args()
    return import_csv(args.csv, args.force)


if __name__ == "__main__":
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s | %(levelname)-8s | %(name)-20s | %(filename)s:%(lineno)-4d | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
    sys.exit(main())
