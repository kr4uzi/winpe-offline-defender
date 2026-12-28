#!/usr/bin/env python3
"""Builds the Windows PE base image of the scanner (winpe-base.wim): the ADK's Windows PE with WMI and BitLocker
support (WinPE-WMI, WinPE-SecureStartup) and the current cumulative update. build-wim.py builds on it.

Adding packages to a Windows image needs DISM, and DISM needs Windows. The Windows here is that same Windows PE:
QEMU boots the ADK's plain winpe.wim with wimboot, and DISM in it services a second copy offline, unattended
(scripts/base/build.cmd). Nothing else of Windows is needed.

Run it on demand or monthly (a systemd timer): it asks Microsoft for the current ADK Windows PE add-on and the
current cumulative update for Windows 11 24H2 (Windows PE 26100), downloads only what is new, and builds only when
one of them changed (or with --force). The cache (--cache) keeps

  adk/<version>/                   winpe.wim, the optional components, BCD and boot.sdi of the add-on
  lcu/<build>/lcu.iso              the cumulative update and the checkpoint update it builds on (a UDF CD)
  base/winpe-base-<...>.wim        the results, with a .json each (versions, packages)
  base/latest.wim                  a symbolic link to the newest

Needs: qemu-system-x86_64 (with hvf on macOS, KVM on Linux), wimlib-imagex, cabextract (or 7-Zip), msiinfo
(msitools), mtools (mformat, mcopy), and to make the update CD hdiutil (macOS) or genisoimage/mkisofs (Linux).
Disk: the update's CD takes about 5 GB in the cache (made with placeholders and filled by the download, so it is
on the disk once). A build needs up to 10 GB more in --work (9.6 GB with the update of December 2026). After a
build, the cache keeps the update and add-on it used and the newest --keep bases.
"""

import argparse
import hashlib
import json
import os
import platform
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import defender_definitions as definitions  # noqa: E402
import winpe_base as base  # noqa: E402

GUEST = Path(__file__).resolve().parent / "base"
WIMBOOT_URL = "https://github.com/ipxe/wimboot/releases/download/v2.9.0/wimboot"
WIMBOOT_SHA256 = "5f067ccdc4d084d5bf77b6c853bd0f8402dfc2b4cd1b103d358993ae97fae8e3"
SCRATCH_SIZE = 60 << 30   # build.cmd finds the scratch disk by this size
OUTPUT_SIZE = 2 << 30
VERSION_FILES = ["Windows/System32/ntoskrnl.exe", "Windows/System32/drivers/fbwf.sys",
                 "Windows/System32/drivers/fvevol.sys", "Windows/System32/drivers/wimfsf.sys",
                 "Windows/System32/Boot/winload.efi"]


def log(message):
    print(f"{time.strftime('%H:%M:%S')} {message}", flush=True)


def fail(message):
    print(f"build-base: {message}", file=sys.stderr)
    sys.exit(1)


def run(*command, **kwargs):
    result = subprocess.run([str(part) for part in command], capture_output=True, text=True, **kwargs)
    if result.returncode != 0:
        fail(f"{Path(str(command[0])).name} failed ({result.returncode}): {(result.stderr or result.stdout).strip()}")
    return result.stdout


# --- files for the build PE ---------------------------------------------------------------------------------------

def write_cpio(target, files):
    """a newc cpio archive of {name: path or bytes}: wimboot takes it as its initrd and puts every file of it into
    X:\\Windows\\System32 (BCD, boot.sdi and boot.wim are its boot files)"""
    with open(target, "wb") as archive:
        def entry(name, size, mode):
            encoded = name.encode() + b"\0"
            header = b"070701" + b"".join(f"{value:08X}".encode() for value in
                                          [0, mode, 0, 0, 1, 0, size, 0, 0, 0, 0, len(encoded), 0])
            archive.write(header + encoded + b"\0" * (-(len(header) + len(encoded)) % 4))

        for name, source in files.items():
            if isinstance(source, bytes):
                entry(name, len(source), 0o100644)
                archive.write(source)
                size = len(source)
            else:
                size = Path(source).stat().st_size
                entry(name, size, 0o100644)
                with open(source, "rb") as file:
                    shutil.copyfileobj(file, archive, 1 << 22)
            archive.write(b"\0" * (-size % 4))
        entry("TRAILER!!!", 0, 0)


def windows_text(text):
    return text.replace("\r\n", "\n").replace("\n", "\r\n").encode("ascii")


def fat_disk(image, size, files):
    """a disk image with an MBR and one FAT32 partition (from 1 MiB on) holding `files` {name: bytes}"""
    with open(image, "wb") as disk:
        disk.truncate(size)
        sectors = size // 512 - 2048
        entry = struct.pack("<B3sB3sII", 0, b"\0\0\0", 0x0C, b"\0\0\0", 2048, sectors)
        disk.write(b"\0" * 446 + entry + b"\0" * 48 + b"\x55\xaa")
    partition = f"{image}@@1M"
    run("mformat", "-i", partition, "-F", "-T", sectors, "-h", 64, "-s", 32, "-H", 2048, "-v", "DOPOUT", "::")
    with tempfile.TemporaryDirectory() as temporary:
        for name, data in files.items():
            (Path(temporary) / name).write_bytes(data)
            run("mcopy", "-i", partition, Path(temporary) / name, f"::/{name}")


def make_udf_iso(folder, iso, label):
    """a UDF CD of `folder` (files over 4 GB need UDF)"""
    if shutil.which("hdiutil"):
        run("hdiutil", "makehybrid", "-udf", "-udf-version", "2.01", "-default-volume-name", label, "-o", iso, folder)
        return
    mkisofs = base.tool("genisoimage", "mkisofs")
    if not mkisofs:
        fail("making the update CD needs hdiutil (macOS) or genisoimage/mkisofs (Linux)")
    run(mkisofs, "-quiet", "-udf", "-allow-limited-size", "-iso-level", "3", "-V", label, "-o", iso, folder)


def placeholder(name):
    return b"winpe-offline-defender placeholder " + hashlib.sha1(name.encode()).hexdigest().encode()


def find_placeholders(image, names):
    """{name: offset} of the placeholders of `names` in a CD image (they start at a 2048-byte sector)"""
    wanted = {placeholder(name): name for name in names}
    prefix = b"winpe-offline-defender placeholder "
    found = {}
    with open(image, "rb") as file:
        position = 0
        while len(found) < len(wanted) and (chunk := file.read(64 << 20)):
            index = chunk.find(prefix)
            while index >= 0:
                marker = chunk[index:index + len(prefix) + 40]
                if (position + index) % 2048 == 0 and marker in wanted:
                    found[wanted[marker]] = position + index
                index = chunk.find(prefix, index + 1)
            position += len(chunk)
            file.seek(position)
    missing = set(names) - set(found)
    if missing:
        fail(f"{image}: no place for {', '.join(sorted(missing))}")
    return found


def lcu_cd(cache, lcu):
    """the CD with the cumulative update: lcu/<build>/lcu.iso, made once per update. It is made with placeholders
    of the .msu files first and the downloads are written into it, so the 5 GB are on the disk once, not twice"""
    folder = Path(cache) / "lcu" / lcu["build"]
    iso = folder / "lcu.iso"
    if iso.is_file() and (folder / "release.json").is_file():
        log(f"cumulative update {lcu['kb']} ({lcu['build']}): in the cache")
        return iso
    log(f"cumulative update {lcu['kb']} ({lcu['build']}): downloading")
    files = {url.rsplit("/", 1)[1]: url for url in lcu["files"]}
    sizes = {name: base.content_length(url) for name, url in files.items()}
    # the checkpoint update(s) first, the update itself last
    names = sorted(files, key=lambda name: (lcu["kb"].lower() in name.lower(), name))
    staging = folder / "cd"
    if staging.exists():
        shutil.rmtree(staging)
    staging.mkdir(parents=True)
    for name in names:
        with open(staging / name, "wb") as file:
            file.write(placeholder(name))
            file.truncate(sizes[name])
    (staging / "ORDER.TXT").write_bytes(windows_text("\n".join(names) + "\n"))
    partial = folder / "lcu.part.iso"  # (hdiutil adds .iso to a name without it)
    make_udf_iso(staging, partial, "LCU")
    shutil.rmtree(staging)
    try:
        for name, offset in sorted(find_placeholders(partial, names).items(), key=lambda item: item[1]):
            base.download_into(files[name], partial, offset, sizes[name], base.sha1_from_name(files[name]))
    except BaseException:
        partial.unlink()
        raise
    partial.replace(iso)
    (folder / "release.json").write_text(json.dumps(dict(lcu, order=names, sizes=sizes), indent=1))
    return iso


def wimboot(cache):
    target = Path(cache) / "wimboot-2.9.0"
    if not target.is_file():
        with urllib.request.urlopen(base._request(WIMBOOT_URL), timeout=base.TIMEOUT) as response:
            data = response.read()
        if hashlib.sha256(data).hexdigest() != WIMBOOT_SHA256:
            fail(f"{WIMBOOT_URL} does not have the expected SHA-256")
        target.write_bytes(data)
    return target


# --- QEMU -----------------------------------------------------------------------------------------------------------

def accelerator():
    if platform.system() == "Darwin":
        # -cpu host with more than one CPU crashes Windows under hvf; a named model of the host's generation does not
        return ["-machine", "q35,accel=hvf", "-cpu", "Skylake-Client-v4"]
    if os.access("/dev/kvm", os.R_OK | os.W_OK):
        return ["-machine", "q35,accel=kvm", "-cpu", "host"]
    return ["-machine", "q35,accel=tcg", "-cpu", "max"]


def disk_usage(folder):
    return sum(entry.stat().st_blocks * 512 for entry in Path(folder).rglob("*") if entry.is_file())


def run_build_pe(work, kernel, initrd, scratch, output, cd, memory, cpus, timeout, debug_socket):
    serial = work / "serial.log"
    command = ["qemu-system-x86_64", "-name", "defender-offline-base", *accelerator(),
               "-smp", str(cpus), "-m", str(memory), "-display", "none", "-nic", "none", "-no-reboot",
               "-kernel", kernel, "-initrd", initrd, "-serial", f"file:{serial}",
               "-qmp", f"unix:{work / 'qmp.sock'},server=on,wait=off"]
    if debug_socket:
        command += ["-chardev", f"socket,id=pesh,path={debug_socket},server=on,wait=off", "-serial", "chardev:pesh"]
    for port, (kind, path) in enumerate([("hd", scratch), ("hd", output), ("cd", cd)]):
        if path is None:
            continue
        media = ",media=cdrom,readonly=on" if kind == "cd" else ""
        command += ["-drive", f"if=none,id=d{port},file={path},format=raw{media}",
                    "-device", f"{'ide-cd' if kind == 'cd' else 'ide-hd'},drive=d{port},bus=ide.{port}"]
    (work / "qemu.cmd").write_text(" ".join(str(part) for part in command) + "\n")
    errors = open(work / "qemu.err", "w")
    process = subprocess.Popen([str(part) for part in command], stdout=subprocess.DEVNULL, stderr=errors)
    started, shown, peak = time.monotonic(), 0, 0
    try:
        while process.poll() is None:
            time.sleep(5)
            if serial.exists() and serial.stat().st_size:
                # Windows PE runs: QEMU has long read the initrd into the guest's memory
                Path(initrd).unlink(missing_ok=True)
                lines = serial.read_bytes().decode("ascii", "replace").splitlines()
                for line in lines[shown:]:
                    if line.strip():
                        log(f"  pe| {line.strip()}")
                shown = len(lines)
            peak = max(peak, disk_usage(work))
            if time.monotonic() - started > timeout:
                process.kill()
                fail(f"the build PE did not finish within {timeout} s (see {serial})")
    except KeyboardInterrupt:
        process.kill()
        raise
    errors.close()
    if process.returncode != 0:
        fail(f"QEMU failed ({process.returncode}): {(work / 'qemu.err').read_text().strip()}")
    return time.monotonic() - started, peak


# --- main ---------------------------------------------------------------------------------------------------------

def versions(wim, work):
    folder = work / "versions"
    run("wimlib-imagex", "extract", wim, 1, *[f"/{path}" for path in VERSION_FILES], f"--dest-dir={folder}",
        "--no-acls", "--nullglob")
    return {Path(path).name: definitions.file_version(folder / Path(path).name)
            for path in VERSION_FILES if (folder / Path(path).name).is_file()}


def prune(cache, keep, lcu_build, adk_version):
    """removes cached updates and add-ons other than the ones just used, and all but the newest `keep` bases"""
    for kind, current in [("lcu", lcu_build), ("adk", adk_version)]:
        if current is None:
            continue
        for folder in (cache / kind).iterdir() if (cache / kind).is_dir() else []:
            if folder.is_dir() and folder.name != current:
                log(f"removing {folder}")
                shutil.rmtree(folder)
    bases = sorted((cache / "base").glob("winpe-base-*.wim"), key=lambda path: path.stat().st_mtime, reverse=True)
    for old in bases[keep:]:
        log(f"removing {old}")
        old.unlink()
        old.with_suffix(".json").unlink(missing_ok=True)
        shutil.rmtree(cache / "logs" / old.stem, ignore_errors=True)


def point_latest(folder, name):
    link = folder / "latest.wim"
    temporary = folder / ".latest.new"
    if temporary.is_symlink() or temporary.exists():
        temporary.unlink()
    temporary.symlink_to(name)
    temporary.replace(link)


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--cache", type=Path, default=base.default_cache(), help=f"cache folder (default {base.default_cache()})")
    parser.add_argument("--work", type=Path, help="folder for the build's disks, about 10 GB (default: in the cache)")
    parser.add_argument("--force", action="store_true", help="build even if the newest base is up to date")
    parser.add_argument("--no-update", action="store_true", help="leave out the cumulative update (unpatched 26100.1)")
    parser.add_argument("--preview", action="store_true", help="also take non-security (preview) cumulative updates")
    parser.add_argument("--kb", help="take this cumulative update (e.g. KB5143579) instead of the newest")
    parser.add_argument("--memory", type=int, default=4096, help="RAM of the build PE in MB (default 4096)")
    parser.add_argument("--cpus", type=int, default=4, help="CPUs of the build PE (default 4)")
    parser.add_argument("--timeout", type=int, default=4 * 3600, help="seconds the build PE may take (default 4 h)")
    parser.add_argument("--keep", type=int, default=2, help="bases to keep (default 2: the new one and the one before)")
    parser.add_argument("--keep-work", action="store_true", help="for debugging: keep the work folder")
    parser.add_argument("--pesh", type=Path, help="for debugging: the guest folder of vm-serial-shell (start.cmd, "
                        "bin/x64/pesh.exe); pesh then runs in the build PE on COM2, at the socket WORK/pesh.sock")
    arguments = parser.parse_args()

    for name in ["qemu-system-x86_64", "wimlib-imagex", "msiinfo", "mformat", "mcopy"]:
        if not shutil.which(name):
            fail(f"{name} is needed")
    cache = arguments.cache.resolve()
    cache.mkdir(parents=True, exist_ok=True)
    started = time.monotonic()

    try:
        adk_version, adk = base.adk_files(cache)
        lcu = None if arguments.no_update else base.latest_lcu(arguments.preview, arguments.kb)
    except (OSError, base.BaseError) as error:
        fail(str(error))

    name = f"winpe-base-{adk_version}-{lcu['build'] if lcu else '26100.1'}"
    results = cache / "base"
    results.mkdir(exist_ok=True)
    if (results / f"{name}.wim").is_file() and not arguments.force:
        point_latest(results, f"{name}.wim")
        log(f"up to date: {results / (name + '.wim')}")
        return

    try:
        cd = lcu_cd(cache, lcu) if lcu else None
        kernel = wimboot(cache)
    except (OSError, base.BaseError) as error:
        fail(str(error))

    work = (arguments.work or cache / "work").resolve()
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True)
    try:
        winpe = adk / "amd64" / "en-us" / "winpe.wim"
        files = {"BCD": adk / "amd64/Media/Boot/BCD", "boot.sdi": adk / "amd64/Media/Boot/boot.sdi",
                 "boot.wim": winpe, "base.img": winpe, "build.cmd": windows_text((GUEST / "build.cmd").read_text())}
        for component in base.OPTIONAL_COMPONENTS:
            language = "en-us/" if component.endswith("_en-us") else ""
            files[f"{component}.cab"] = adk / "amd64" / "WinPE_OCs" / f"{language}{component}.cab"
        launch = []
        if arguments.pesh:
            # wimboot puts every file into System32: start.cmd starts the pesh.exe next to it
            files["pesh.exe"] = arguments.pesh / "bin" / "x64" / "pesh.exe"
            files["pesh.cmd"] = arguments.pesh / "start.cmd"
            launch.append("%SYSTEMROOT%\\System32\\pesh.cmd, COM2")
        launch.append("%SYSTEMROOT%\\System32\\cmd.exe, /c %SYSTEMROOT%\\System32\\build.cmd")
        files["winpeshl.ini"] = windows_text("[LaunchApps]\n" + "\n".join(launch) + "\n")
        initrd = work / "initrd.cpio"
        write_cpio(initrd, files)
        scratch = work / "scratch.img"
        with open(scratch, "wb") as file:
            file.truncate(SCRATCH_SIZE)
        output = work / "output.img"
        fat_disk(output, OUTPUT_SIZE, {"OUTPUT.TAG": b"winpe-offline-defender build-base\r\n"})

        log(f"building {name} in Windows PE (QEMU)")
        seconds, peak = run_build_pe(work, kernel, initrd, scratch, output, cd, arguments.memory, arguments.cpus,
                                     arguments.timeout, work / "pesh.sock" if arguments.pesh else None)
        result = work / "result"
        result.mkdir()
        run("mcopy", "-i", f"{output}@@1M", "-s", "-n", "::/", result)
        status = (result / "RESULT.TXT").read_text().strip() if (result / "RESULT.TXT").is_file() else "no result"
        logs = cache / "logs" / name
        if logs.exists():
            shutil.rmtree(logs)
        shutil.copytree(result, logs, ignore=shutil.ignore_patterns("*.wim"))
        shutil.copy2(work / "serial.log", logs / "serial.log")
        if status != "ok" or not (result / "winpe-base.wim").is_file():
            fail(f"the build PE failed: {status} (logs: {logs})")
        found = versions(result / "winpe-base.wim", work)
        shutil.move(result / "winpe-base.wim", results / f"{name}.wim")
        info = {"adk": adk_version, "update": lcu, "built": time.strftime("%Y-%m-%d %H:%M:%S"),
                "build_pe_seconds": round(seconds), "work_peak_bytes": peak, "versions": found}
        (results / f"{name}.json").write_text(json.dumps(info, indent=1))
        point_latest(results, f"{name}.wim")
        prune(cache, max(arguments.keep, 1), lcu["build"] if lcu else None, adk_version)
    finally:
        if not arguments.keep_work:
            shutil.rmtree(work, ignore_errors=True)
    size = (results / f"{name}.wim").stat().st_size >> 20
    log(f"done: {results / (name + '.wim')} ({size} MB) in {(time.monotonic() - started) / 60:.0f} min "
        f"(build PE {seconds / 60:.0f} min, work folder peak {peak / (1 << 30):.1f} GB); "
        + ", ".join(f"{key} {value}" for key, value in found.items()))


if __name__ == "__main__":
    main()
