#!/usr/bin/env python3
"""Package the project into dlp-gateway.zip:  python3 build_zip.py [output.zip]"""
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
EXCLUDED_DIRS = {"__pycache__", ".venv", "venv", "data", ".git", "dist", ".pytest_cache", ".mitmproxy", "mitm"}
EXCLUDED_SUFFIXES = {".pyc", ".db", ".db-wal", ".db-shm", ".sqlite", ".key", ".pem", ".p12",
                     ".log", ".zip", ".pcap", ".pcapng"}
EXCLUDED_NAMES = {".env", "secret.key"}


def included(path: Path) -> bool:
    relative = path.relative_to(ROOT)
    return (path.is_file() and not path.is_symlink()
            and not EXCLUDED_DIRS.intersection(relative.parts[:-1])
            and path.suffix not in EXCLUDED_SUFFIXES and path.name not in EXCLUDED_NAMES)


def main() -> None:
    target = Path(sys.argv[1] if len(sys.argv) > 1 else ROOT / "dlp-gateway.zip").resolve()
    files = sorted(p for p in ROOT.rglob("*") if included(p))
    with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as archive:
        for path in files:
            archive.write(path, Path("dlp-gateway") / path.relative_to(ROOT))
    print(f"{target}: {len(files)} files")


if __name__ == "__main__":
    main()
