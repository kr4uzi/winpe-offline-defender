#!/usr/bin/env python3
"""Keeps the latest Microsoft Defender definitions unpacked in a folder, for a PXE server to hand to wimboot.

Run it as often as you like (a systemd timer, cron): it asks Microsoft which version is current, and downloads only
when that is not the version it already has. For each architecture the result is

  DEST/x64/1.467.143.0/       mpengine.dll, mpasbase.vdm, mpasdlta.vdm, mpavbase.vdm, mpavdlta.vdm
  DEST/x64/current            a symbolic link to the newest complete version

The link changes in one step, once a version is complete, so whoever reads DEST/x64/current always gets a whole
set. The previous version stays (--keep) for downloads which started before the change.

Needs bsdtar, cabextract or 7-Zip to unpack. Exit code 0: up to date (whether something was downloaded or not).
"""

import argparse
import os
import shutil
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import defender_definitions as definitions  # noqa: E402


def log(message):
    print(message, flush=True)


def numeric(version):
    return tuple(int(part) for part in version.split("."))


def installed_versions(folder):
    return sorted((entry for entry in folder.iterdir() if entry.is_dir() and not entry.is_symlink()
                   and all(part.isdigit() for part in entry.name.split(".")) and definitions.complete(entry)),
                  key=lambda entry: numeric(entry.name))


def point_current(folder, version):
    """DEST/arch/current -> version, replaced in one step"""
    link = folder / "current"
    if link.is_symlink() and os.readlink(link) == version:
        return
    temporary = folder / ".current.new"
    if temporary.is_symlink() or temporary.exists():
        temporary.unlink()
    temporary.symlink_to(version, target_is_directory=True)
    temporary.replace(link)


def update(destination, arch, keep, package=None):
    folder = destination / arch
    folder.mkdir(parents=True, exist_ok=True)

    url = None
    if package is None:
        version, url = definitions.latest(arch)
        if (folder / version).is_dir() and definitions.complete(folder / version):
            point_current(folder, version)
            log(f"{arch}: {version} is current")
            return

    with tempfile.TemporaryDirectory(prefix=".download-", dir=folder) as temporary:
        work = Path(temporary)
        if package is None:
            log(f"{arch}: downloading {version}")
            package = work / definitions.PACKAGE_NAMES[arch]
            definitions.download(url, package)

        unpacked = work / "unpacked"
        definitions.unpack(package, unpacked)
        found = definitions.version(unpacked)
        if not found:
            raise definitions.DefinitionsError(f"{package} has no readable version")
        if url and found != version:
            log(f"{arch}: warning: Microsoft announced {version}, the package is {found}")
        version = found
        for file in unpacked.iterdir():
            file.chmod(0o644)
        unpacked.chmod(0o755)

        target = folder / version
        if target.exists():
            shutil.rmtree(target)
        unpacked.rename(target)

    # the newest wins: a --package of an older version is kept, but does not become current
    newest = installed_versions(folder)[-1].name
    point_current(folder, newest)
    log(f"{arch}: {version} unpacked, current is {newest}")

    for old in installed_versions(folder)[:-keep]:
        if old.name != newest:
            shutil.rmtree(old)
            log(f"{arch}: removed {old.name}")


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("destination", type=Path, help="folder to keep the definitions in, e.g. /srv/pxe/defender")
    parser.add_argument("--arch", choices=definitions.ARCHITECTURES, action="append",
                        help="architecture to update (repeatable, default: x64, the one defender-offline uses)")
    parser.add_argument("--keep", type=int, default=2, help="versions to keep per architecture (default 2)")
    parser.add_argument("--package", type=Path, help="unpack this package instead of downloading one (needs one --arch)")
    arguments = parser.parse_args()

    architectures = arguments.arch or ["x64"]
    if arguments.keep < 1:
        parser.error("--keep must be at least 1")
    if arguments.package and len(architectures) != 1:
        parser.error("--package needs exactly one --arch")

    failed = False
    for arch in architectures:
        try:
            update(arguments.destination, arch, arguments.keep, arguments.package)
        except (OSError, definitions.DefinitionsError) as error:
            log(f"{arch}: failed: {error}")
            failed = True
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
