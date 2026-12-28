#!/usr/bin/env python3
"""Builds the Defender Offline Windows PE image (a bootable WIM, e.g. for wimboot) from a Windows 10 or 11 ISO.

The image is made of the Windows PE base build-base.py makes (winpe-base.wim: the ADK's Windows PE with WMI,
BitLocker support and the current cumulative update; --base, by default the newest in build-base.py's cache).
The scanner comes from the ISO's install.wim:
  - Program Files\\Windows Defender: the offline scanner (Offline\\OfflineScannerShell.exe) and the platform files
    it needs, with their language resources
  - Windows\\System32\\offreg.dll, which the scanner needs to read the registry of a Windows 7

The image starts defender-offline.exe (winpeshl.ini). The architecture of the
image is x64 only (a 64-bit Windows 10 or 11 ISO, the mingw build): older and 32-bit machines are left to other
tools (e.g. DaRT 7 with its System Sweeper).

Definitions go into the image only when asked for (--definitions, --download-definitions). Without them the
scanner uses what the PXE server hands to wimboot (see update-definitions.py), or else the definitions of the
Windows it scans.

Needs wimlib-imagex, and to read the ISO hdiutil (macOS) or 7-Zip (7zz, 7z). Unpacking a definitions package needs
bsdtar, cabextract or 7-Zip.
"""

import argparse
import plistlib
import shutil
import struct
import subprocess
import sys
import tempfile
from contextlib import contextmanager
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import defender_definitions as definitions  # noqa: E402
import winpe_base  # noqa: E402

REPOSITORY = Path(__file__).resolve().parent.parent

# what Microsoft's own offline scan stages for OfflineScannerShell.exe. EppManifest.dll and MsMpLics.dll come from
# the Offline folder, where the scanner's own copies are
SCANNER_FILES = [
    "EppManifest.dll",
    "MpAsDesc.dll",
    "MpClient.dll",
    "MpCmdRun.exe",
    "MpCommu.dll",
    "MpSvc.dll",
    "MsMpEng.exe",
    "MsMpLics.dll",
    "MsMpRes.dll",
]
OFFLINE_FILES = ["EppManifest.dll", "MsMpLics.dll", "OfflineScannerShell.exe"]
RESOURCE_FILES = ["eppmanifest.dll.mui", "mpasdesc.dll.mui", "msmpres.dll.mui", "offlinescannershell.exe.mui"]

MACHINES = {0x8664: "x64", 0x014C: "x86"}
BUILD_DIRECTORY = REPOSITORY / "build" / "mingw"

WINPESHL = "[LaunchApps]\r\nX:\\DefenderOffline\\defender-offline.exe\r\n"


def fail(message):
    print(f"build-wim: {message}", file=sys.stderr)
    sys.exit(1)


def run(*command, quiet=True, **kwargs):
    result = subprocess.run([str(part) for part in command], capture_output=quiet, text=True, **kwargs)
    if result.returncode != 0:
        details = (result.stderr or result.stdout or "").strip() if quiet else ""
        fail(f"{Path(str(command[0])).name} failed ({result.returncode})" + (f":\n{details}" if details else ""))
    return result


def tool(*names):
    for name in names:
        path = shutil.which(name)
        if path:
            return path
    return None


def architecture(executable):
    """x64 or x86, from the PE header"""
    with open(executable, "rb") as file:
        header = file.read(4096)
    if header[:2] != b"MZ":
        fail(f"{executable} is not a Windows executable")
    offset = struct.unpack_from("<I", header, 0x3C)[0]
    if header[offset:offset + 4] != b"PE\0\0":
        fail(f"{executable} is not a Windows executable")
    machine = struct.unpack_from("<H", header, offset + 4)[0]
    if machine not in MACHINES:
        fail(f"{executable} is for an unsupported machine (0x{machine:04X})")
    return MACHINES[machine]


@contextmanager
def install_image(iso, work):
    """the path of the ISO's install.wim (or install.esd)"""
    names = ["install.wim", "install.esd"]
    hdiutil = tool("hdiutil")
    if hdiutil:
        attached = run(hdiutil, "attach", "-readonly", "-nobrowse", "-plist", iso)
        mounts = [entity["mount-point"] for entity in plistlib.loads(attached.stdout.encode())["system-entities"] if "mount-point" in entity]
        if not mounts:
            fail(f"{iso} has no file system hdiutil can mount")
        try:
            found = [Path(mounts[0]) / "sources" / name for name in names if (Path(mounts[0]) / "sources" / name).exists()]
            if not found:
                fail(f"{iso} has no sources/install.wim or sources/install.esd")
            yield found[0]
        finally:
            subprocess.run([hdiutil, "detach", mounts[0]], capture_output=True)
        return

    sevenzip = tool("7zz", "7z")
    if not sevenzip:
        fail("reading the ISO needs hdiutil (macOS) or 7-Zip (7zz or 7z)")
    print("extracting install.wim from the ISO")
    run(sevenzip, "e", "-y", f"-o{work}", iso, "sources/install.wim", "sources/install.esd")
    found = [work / name for name in names if (work / name).exists()]
    if not found:
        fail(f"{iso} has no sources/install.wim or sources/install.esd")
    yield found[0]


def find(folder, name):
    """the entry of `folder` called `name`, whatever its case"""
    for entry in folder.iterdir():
        if entry.name.lower() == name.lower():
            return entry
    return None


def stage_scanner(defender, scanner):
    """Microsoft's scanner files from the extracted Program Files\\Windows Defender into `scanner`"""
    offline = find(defender, "Offline")
    if offline is None:
        fail("the ISO's Windows has no Program Files\\Windows Defender\\Offline")

    scanner.mkdir(parents=True)
    for name in SCANNER_FILES:
        source = (find(offline, name) if name in OFFLINE_FILES else None) or find(defender, name)
        if source is None:
            fail(f"the ISO's Windows Defender has no {name}")
        shutil.copy2(source, scanner / name)
    shell = find(offline, "OfflineScannerShell.exe")
    if shell is None:
        fail("the ISO's Windows Defender has no Offline\\OfflineScannerShell.exe")
    shutil.copy2(shell, scanner / shell.name)

    # the language resources, in each language the ISO has (en-US, de-DE, ...)
    languages = []
    for folder in sorted(entry for entry in defender.iterdir() if entry.is_dir() and "-" in entry.name):
        resources = [entry for entry in folder.iterdir() if entry.name.lower() in RESOURCE_FILES]
        if resources:
            (scanner / folder.name).mkdir()
            for resource in resources:
                shutil.copy2(resource, scanner / folder.name / resource.name)
            languages.append(folder.name)
    if not languages:
        fail("the ISO's Windows Defender has no language resources")
    return languages


def stage_definitions(source, arch, target, work):
    """the definitions into `target`: from a package, a folder with the unpacked files, or (source None) Microsoft"""
    try:
        if source is None:
            version, url = definitions.latest(arch)
            print(f"downloading definitions {version} ({arch})")
            source = work / definitions.PACKAGE_NAMES[arch]
            definitions.download(url, source)
        if source.is_dir():
            if not definitions.complete(source):
                fail(f"{source} lacks some of {', '.join(definitions.FILES)}")
            target.mkdir(parents=True)
            for name in definitions.FILES:
                shutil.copy2(source / name, target / name)
        else:
            definitions.unpack(source, target)
        return definitions.version(target) or "unknown version"
    except (OSError, definitions.DefinitionsError) as error:
        fail(f"definitions: {error}")


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("iso", type=Path, help="Windows 10 or 11 ISO (x64)")
    parser.add_argument("output", type=Path, help="the WIM to write, e.g. defender-offline.wim")
    parser.add_argument("--base", type=Path, help="the Windows PE base (winpe-base.wim from build-base.py; default "
                        f"the newest in {winpe_base.default_cache() / 'base'})")
    parser.add_argument("--index", type=int, default=1, help="image of install.wim to take the files from (default 1)")
    parser.add_argument("--build", type=Path, help="folder with defender-offline.exe and sighook.dll "
                        "(default build/mingw)")
    built_in = parser.add_mutually_exclusive_group()
    built_in.add_argument("--definitions", type=Path, help="build these definitions into the image: a package "
                          "(mpam-fe.exe; for x64 also called mpam-fex64.exe) or a folder with its unpacked files")
    built_in.add_argument("--download-definitions", action="store_true",
                          help="build the latest definitions from Microsoft into the image")
    parser.add_argument("--overlay", type=Path, action="append", default=[],
                        help="folder whose contents go into the image on top of everything else (repeatable)")
    arguments = parser.parse_args()

    wimlib = tool("wimlib-imagex")
    if not wimlib:
        fail("wimlib-imagex is needed (brew install wimlib, apt install wimtools)")
    base = arguments.base or winpe_base.latest_base()
    if base is None:
        fail("no Windows PE base: run build-base.py first, or give --base")
    for path in [arguments.iso, base, arguments.definitions, *arguments.overlay]:
        if path is not None and not path.exists():
            fail(f"{path} does not exist")

    with tempfile.TemporaryDirectory(prefix="defender-offline-") as temporary:
        work = Path(temporary)
        windows = work / "windows"
        windows.mkdir()

        with install_image(arguments.iso, work) as install:
            print(f"extracting Windows Defender from {install.name} (image {arguments.index})")
            run(wimlib, "extract", install, arguments.index,
                "/Program Files/Windows Defender",
                "/Windows/System32/offreg.dll",
                f"--dest-dir={windows}", "--no-acls")

        defender = windows / "Windows Defender"
        if not defender.is_dir() or not (windows / "offreg.dll").is_file():
            fail("the ISO's Windows lacks Windows Defender or offreg.dll")

        stage = work / "stage"
        application = stage / "DefenderOffline"
        languages = stage_scanner(defender, application / "Scanner")
        shutil.copy2(windows / "offreg.dll", application / "Scanner" / "Offreg.dll")
        arch = architecture(application / "Scanner" / "OfflineScannerShell.exe")
        if arch != "x64":
            fail(f"the ISO is {arch}: only x64 images are supported")

        build = arguments.build or BUILD_DIRECTORY
        for name in ["defender-offline.exe", "sighook.dll"]:
            if not (build / name).is_file():
                fail(f"{build / name} is missing: build it first (cmake --build --preset mingw)")
            if architecture(build / name) != arch:
                fail(f"{build / name} is {architecture(build / name)}, the ISO is {arch}")
            shutil.copy2(build / name, application / name)

        (application / "Definitions").mkdir()
        built_in = None
        if arguments.definitions or arguments.download_definitions:
            built_in = stage_definitions(arguments.definitions, arch, application / "Definitions" / "unpacked", work)

        system32 = stage / "Windows" / "System32"
        system32.mkdir(parents=True)
        (system32 / "winpeshl.ini").write_bytes(WINPESHL.encode("ascii"))

        for overlay in arguments.overlay:
            shutil.copytree(overlay, stage, dirs_exist_ok=True)

        print(f"writing {arguments.output} (base {base.resolve().name})")
        image = work / "image.wim"
        run(wimlib, "export", base, 1, image, "Defender Offline", "--boot")
        # one command: everything staged goes on top of Windows PE. Left out: the cumulative update's manifests
        # (Windows\servicing\MumX, an ESD of about 130 MB that does not compress), needed only to service the image
        # again. Windows PE holds the image in RAM: with them, a 2 GB machine had too little for the scan engine
        # (0x80501002)
        run(wimlib, "update", image, 1, input=f'delete --force --recursive "/Windows/servicing/MumX"\nadd "{stage}" "/"\n')
        run(wimlib, "optimize", image)

        arguments.output.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(image, arguments.output)

    size = arguments.output.stat().st_size / (1 << 20)
    print(f"done: {arguments.output} ({size:.0f} MB, {arch}, scanner languages {', '.join(languages)}, "
          f"{'definitions ' + built_in if built_in else 'no definitions built in'})")


if __name__ == "__main__":
    main()
