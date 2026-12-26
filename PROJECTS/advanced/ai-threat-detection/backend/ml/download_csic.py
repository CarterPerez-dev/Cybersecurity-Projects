"""
©AngelaMos | 2026
download_csic.py

CSIC 2010 dataset downloader with progress display and
integrity checking

download_csic fetches normalTrafficTraining.txt, normal
TrafficTest.txt, and anomalousTrafficTest.txt from the
Universidad de la Republica GitLab mirror via httpx
streaming, writing to data/datasets/csic2010/. Skips
files that already exist above MIN_FILE_BYTES (1MB).
Shows download progress (percentage or MB), computes
SHA-256 via _compute_sha256, and warns on suspiciously
small downloads

A file is written under another name and gets its own once
all of it has arrived, because a part of it would look like
the whole dataset to the next run and to the training. httpx
raises an error if a response ends early. The return value,
and the exit code of the script, say whether every file is
there

Connects to:
  ml/data_loader  - downloaded files consumed by
                     parse_csic_file
"""

import hashlib
import logging
import sys
from pathlib import Path

import httpx


logger = logging.getLogger(__name__)

DATASET_DIR = Path("data/datasets/csic2010")

BASE_URL = (
    "https://gitlab.fing.edu.uy"
    "/gsi/web-application-attacks-datasets"
    "/-/raw/master/csic_2010"
)

FILES = [
    "normalTrafficTraining.txt",
    "normalTrafficTest.txt",
    "anomalousTrafficTest.txt",
]

MIN_FILE_BYTES = 1_000_000


def _compute_sha256(path: Path) -> str:
    """
    Compute SHA-256 hash of a file
    """
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _is_present(path: Path) -> bool:
    """
    Whether there is a file of a size the dataset can have
    """
    return path.exists() and path.stat().st_size > MIN_FILE_BYTES


def download_csic(
    output_dir: Path = DATASET_DIR,
) -> bool:
    """
    Download CSIC 2010 dataset files, and return whether all of them are there
    """
    output_dir.mkdir(parents = True, exist_ok = True)

    for filename in FILES:
        dest = output_dir / filename

        if _is_present(dest):
            logger.info("Skipping %s (already exists)", filename)
            continue

        url = f"{BASE_URL}/{filename}"
        logger.info("Downloading %s", url)
        print(f"Downloading {filename}...")

        part = dest.with_suffix(".part")
        try:
            with (
                    httpx.stream("GET",
                                 url,
                                 follow_redirects = True) as response,
                    open(part,
                         "wb") as f,
            ):
                response.raise_for_status()
                total = int(response.headers.get("content-length", 0))
                for chunk in response.iter_bytes(chunk_size = 65536):
                    f.write(chunk)
                    downloaded = response.num_bytes_downloaded
                    if total > 0:
                        sys.stdout.write(f"\r  {downloaded * 100 / total:.0f}%")
                    else:
                        sys.stdout.write(f"\r  {downloaded / 1_048_576:.1f} MB")
                    sys.stdout.flush()
            part.replace(dest)
            print()
        except Exception as exc:
            logger.error(
                "Failed to download %s: %s",
                filename,
                exc,
            )
            print(f"\nError downloading {filename}: {exc}")
            continue
        finally:
            part.unlink(missing_ok = True)

        size = dest.stat().st_size
        sha = _compute_sha256(dest)
        print(f"  Saved: {dest}"
              f" ({size:,} bytes, sha256={sha[:12]})")

        if size < MIN_FILE_BYTES:
            print(f"  WARNING: {filename} is suspiciously"
                  f" small ({size:,} bytes)")

    print(f"\nDataset directory: {output_dir.resolve()}")
    return all(_is_present(output_dir / filename) for filename in FILES)


if __name__ == "__main__":
    logging.basicConfig(level = logging.INFO)
    sys.exit(0 if download_csic() else 1)
