"""Package committed application files and their exact Git revision for App Service."""

import argparse
from pathlib import Path
import subprocess
from zipfile import ZIP_DEFLATED, ZipFile


def git(*args: str) -> bytes:
    return subprocess.check_output(["git", *args])


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--revision", default="HEAD")
    args = parser.parse_args()
    revision = git("rev-parse", "--verify", f"{args.revision}^{{commit}}").decode().strip()
    paths = git("ls-tree", "-r", "--name-only", revision, "--", "nightwatch", "requirements.txt")
    files = paths.decode().splitlines()
    if "nightwatch/api.py" not in files or "requirements.txt" not in files:
        parser.error("revision lacks the application or dependency manifest")
    with ZipFile(args.archive, "w", ZIP_DEFLATED) as archive:
        for name in files:
            archive.writestr(name, git("show", f"{revision}:{name}"))
        archive.writestr(".nightwatch-revision", revision)
    print(revision)


if __name__ == "__main__":
    main()
