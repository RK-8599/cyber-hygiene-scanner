"""Check both archives against the tracked release tree before publication."""

import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path, PurePosixPath

from check_tree import forbidden, secret

tracked = set(subprocess.check_output(["git", "ls-files", "-z"]).decode().split("\0"))
license_text = Path("LICENSE").read_bytes()


def check(name, data, wheel):
    path = PurePosixPath(name)
    if (
        path.is_absolute()
        or ".." in path.parts
        or forbidden(path)
        or secret.search(data)
    ):
        raise SystemExit(f"Blocked release entry: {name}")
    if wheel:
        if path.parts[0].endswith(".dist-info"):
            return
        if path.parts[0] != "cyber_hygiene":
            raise SystemExit(f"Unexpected package: {name}")
        path = Path("app", *path.parts[1:])
    elif path.parts[0].endswith(".egg-info") or name in {"PKG-INFO", "setup.cfg"}:
        return
    if str(path) not in tracked or Path(path).read_bytes() != data:
        raise SystemExit(f"Untracked or modified archive entry: {name}")


def verify(folder):
    (wheel,) = folder.glob("*.whl")
    (source,) = folder.glob("*.tar.gz")
    with zipfile.ZipFile(wheel) as z:
        if not any(
            n.endswith("/licenses/LICENSE") and z.read(n) == license_text
            for n in z.namelist()
        ):
            raise SystemExit("Missing wheel license")
        for name in z.namelist():
            check(name, z.read(name), True)
    with tarfile.open(source) as archive:
        licensed = False
        for entry in archive:
            if entry.isdir():
                continue
            if not entry.isfile():
                raise SystemExit("Unexpected archive link")
            name = entry.name.split("/", 1)[1]
            data = archive.extractfile(entry).read()
            licensed |= name == "LICENSE" and data == license_text
            check(name, data, False)
        if not licensed:
            raise SystemExit("Missing source license")
    print("Verified wheel and source contents and licenses")


if __name__ == "__main__":
    verify(Path(sys.argv[1]))
