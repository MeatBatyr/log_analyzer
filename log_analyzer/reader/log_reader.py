import os
from pathlib import Path

def read_logs(path: Path):
    if not path.exists():
        raise ValueError("Path does not exist")

    if path.is_file():
        yield from read_file_lines(path)
    elif path.is_dir():
        for file_path in path.rglob("*"):
            if file_path.is_file():
                yield from read_file_lines(file_path)
def read_file_lines(path: Path):
    f = path.open("r", encoding="utf-8", errors="ignore")
    try:
        for line in f:
            yield line.rstrip("\n")
    finally:
        f.close()