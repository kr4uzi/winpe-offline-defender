"""The parts of the Windows PE base image: Microsoft's downloads, found and cached. Used by build-base.py.

- The Windows PE add-on of the Windows ADK: its winpe.wim (amd64) and the optional components the scanner needs.
  Microsoft's link leads to a WiX bootstrapper (adkwinpesetup.exe); its manifest names the add-on's version and
  every file with its SHA1. The files are MSI packages whose cabinets hold the ADK folders.
- The current cumulative update (LCU) for Windows 11 24H2 / Windows PE 26100, x64, and the checkpoint update it
  builds on, from the Microsoft Update Catalog. Their file names end in their SHA1.

Everything lands in a cache folder and is downloaded again only when Microsoft offers something new.
Needs cabextract (or 7-Zip) and msiinfo (msitools).
"""

import datetime
import hashlib
import html
import json
import os
import re
import shutil
import struct
import subprocess
import tempfile
import time
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path

USER_AGENT = "winpe-offline-defender"
TIMEOUT = 120

# "Download the Windows PE add-on for the Windows ADK 10.1.26100.x" (learn.microsoft.com, adk-install)
ADK_WINPE_LINK = "https://go.microsoft.com/fwlink/?linkid=2289981"
# the MSI packages of the add-on with the files we take, and those files' paths below the add-on's
# "Windows Preinstallation Environment" folder
ADK_PACKAGES = {
    "Windows PE wims (DesktopEditions)": ["amd64/en-us/winpe.wim"],
    "Windows PE Optional Packages (DesktopEditions)": [
        "amd64/WinPE_OCs/WinPE-WMI.cab",
        "amd64/WinPE_OCs/en-us/WinPE-WMI_en-us.cab",
        "amd64/WinPE_OCs/WinPE-SecureStartup.cab",
        "amd64/WinPE_OCs/en-us/WinPE-SecureStartup_en-us.cab",
    ],
    # the boot files wimboot needs next to the WIM
    "Windows PE Boot Files (DesktopEditions)": ["amd64/Media/Boot/BCD"],
    "Windows PE Boot Files (OnecoreUAP)": ["amd64/Media/Boot/boot.sdi"],
}
# in the order DISM adds them (SecureStartup needs WMI)
OPTIONAL_COMPONENTS = ["WinPE-WMI", "WinPE-WMI_en-us", "WinPE-SecureStartup", "WinPE-SecureStartup_en-us"]
WINPE_ROOT = "Windows Kits/10/Assessment and Deployment Kit/Windows Preinstallation Environment/"

CATALOG = "https://www.catalog.update.microsoft.com/"
# the LCU of the Windows release Windows PE 26100 belongs to
LCU_QUERY = "Cumulative Update for Windows 11, version 24H2 for x64-based Systems"
# (titles before 2025 have "Version" and no build number)
LCU_TITLE = re.compile(r"^(\d{4}-\d{2}) Cumulative Update for Windows 11,? version 24H2 for x64-based Systems "
                       r"\((KB\d+)\)(?: \((26100\.\d+)\))?$", re.IGNORECASE)


class BaseError(Exception):
    pass


def default_cache():
    """where build-base.py keeps its downloads and results, and where build-wim.py looks for the base"""
    return Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache") / "winpe-offline-defender"


def latest_base(cache=None):
    """the newest winpe-base.wim build-base.py made, or None"""
    link = Path(cache or default_cache()) / "base" / "latest.wim"
    return link.resolve() if link.is_file() else None


def log(message):
    print(message, flush=True)


def _request(url, data=None):
    return urllib.request.Request(url, data=data, headers={"User-Agent": USER_AGENT})


def fetch_text(url, data=None):
    with urllib.request.urlopen(_request(url, data), timeout=TIMEOUT) as response:
        return response.read().decode("utf-8", "replace")


def sha1_of(path):
    digest = hashlib.sha1()
    with open(path, "rb") as file:
        while chunk := file.read(1 << 22):
            digest.update(chunk)
    return digest.hexdigest()


def download(url, target, sha1=None, size=None):
    """`url` into `target` (kept if it is there and its SHA1 matches), checked against `sha1` and `size`"""
    target = Path(target)
    if target.is_file() and (sha1 is None or sha1_of(target) == sha1.lower()):
        return target
    target.parent.mkdir(parents=True, exist_ok=True)
    partial = target.with_name(target.name + ".part")
    started = time.monotonic()
    with urllib.request.urlopen(_request(url), timeout=TIMEOUT) as response, open(partial, "wb") as file:
        shutil.copyfileobj(response, file, 1 << 22)
    got = partial.stat().st_size
    if size is not None and got != int(size):
        partial.unlink()
        raise BaseError(f"{url}: {got} bytes, expected {size}")
    if sha1 is not None and sha1_of(partial) != sha1.lower():
        partial.unlink()
        raise BaseError(f"{url}: SHA1 does not match {sha1}")
    partial.replace(target)
    log(f"  downloaded {target.name} ({got >> 20} MB, {time.monotonic() - started:.0f} s)")
    return target


def content_length(url):
    request = _request(url)
    request.method = "HEAD"
    with urllib.request.urlopen(request, timeout=TIMEOUT) as response:
        length = response.headers.get("Content-Length")
    if not length:
        raise BaseError(f"{url}: no Content-Length")
    return int(length)


def download_into(url, target, offset, size, sha1=None):
    """`url` into the file `target` from byte `offset` on (a placeholder of `size` bytes), checked against `sha1`"""
    started = time.monotonic()
    digest = hashlib.sha1()
    got = 0
    with urllib.request.urlopen(_request(url), timeout=TIMEOUT) as response, open(target, "r+b") as file:
        file.seek(offset)
        while chunk := response.read(1 << 22):
            got += len(chunk)
            if got > size:
                break
            digest.update(chunk)
            file.write(chunk)
    if got != size:
        raise BaseError(f"{url}: {got} bytes, expected {size}")
    if sha1 is not None and digest.hexdigest() != sha1.lower():
        raise BaseError(f"{url}: SHA1 does not match {sha1}")
    log(f"  downloaded {url.rsplit('/', 1)[1]} ({got >> 20} MB, {time.monotonic() - started:.0f} s)")


def tool(*names):
    for name in names:
        path = shutil.which(name)
        if path:
            return path
    return None


def extract_cab(cabinet, destination, names=None):
    """files of a cabinet (all, or the ones named) into `destination`"""
    cabextract, sevenzip = tool("cabextract"), tool("7zz", "7z")
    if cabextract:
        command = [cabextract, "-q", "-d", destination, *[arg for name in names or [] for arg in ("-F", name)], cabinet]
    elif sevenzip:
        command = [sevenzip, "x", "-y", f"-o{destination}", cabinet, *(names or [])]
    else:
        raise BaseError("unpacking cabinets needs cabextract or 7-Zip")
    result = subprocess.run([str(part) for part in command], capture_output=True, text=True)
    if result.returncode != 0:
        raise BaseError(f"unpacking {cabinet} failed: {(result.stderr or result.stdout).strip()}")


# --- the ADK's Windows PE add-on --------------------------------------------------------------------------------

def burn_manifest(bootstrapper):
    """the manifest of a WiX Burn bootstrapper: the first file of the cabinet attached to it (the UX container)"""
    data = Path(bootstrapper).read_bytes()
    offset = 0
    while (offset := data.find(b"MSCF\0\0\0\0", offset)) >= 0:
        size = struct.unpack_from("<I", data, offset + 8)[0]
        minor, major = data[offset + 24], data[offset + 25]
        if (major, minor) == (1, 3) and offset + size <= len(data):
            with tempfile.TemporaryDirectory() as temporary:
                cabinet = Path(temporary) / "ux.cab"
                cabinet.write_bytes(data[offset:offset + size])
                extract_cab(cabinet, temporary, ["0"])
                manifest = Path(temporary) / "0"
                if manifest.is_file():
                    return manifest.read_bytes()
        offset += 8
    raise BaseError(f"{bootstrapper} has no WiX Burn manifest")


def adk_release(cache):
    """(version, base URL, {MSI package title: [(file name, SHA1, size), ...]}) of the add-on Microsoft offers now"""
    folder = Path(cache) / "adk"
    folder.mkdir(parents=True, exist_ok=True)
    with urllib.request.urlopen(_request(ADK_WINPE_LINK), timeout=TIMEOUT) as response:
        url = response.geturl()
        bootstrapper = folder / "adkwinpesetup.exe"
        bootstrapper.write_bytes(response.read())
    root = ET.fromstring(burn_manifest(bootstrapper).decode("utf-8-sig"))
    ns = {"b": root.tag[1:].split("}")[0]}
    version = root.find("b:Registration", ns).get("Version")
    payloads = {payload.get("Id"): payload for payload in root.iter(f"{{{ns['b']}}}Payload")}
    packages = {}
    for package in root.iter(f"{{{ns['b']}}}MsiPackage"):
        files = []
        for reference in package.iter(f"{{{ns['b']}}}PayloadRef"):
            payload = payloads[reference.get("Id")]
            files.append((payload.get("FilePath").replace("\\", "/"), payload.get("Hash"), int(payload.get("FileSize"))))
        msi = next((name for name, _, _ in files if name.endswith(".msi")), None)
        if msi:
            title = re.sub(r"-[a-z0-9]+_[a-z]{2}-[a-z]{2}$", "", Path(msi).stem, flags=re.I)  # "...-x86_en-us"
            packages[title] = files
    base = url.rsplit("/", 1)[0] + "/"
    return version, base, packages


def msi_table(msi, name):
    result = subprocess.run(["msiinfo", "export", str(msi), name], capture_output=True, text=True)
    if result.returncode != 0:
        raise BaseError(f"msiinfo export {msi} {name}: {result.stderr.strip()}")
    return [line.split("\t") for line in result.stdout.splitlines()[3:]]


def msi_files(msi):
    """{path below the add-on's WinPE folder: (file key, cabinet)} of an MSI with external cabinets"""
    directories = {row[0]: (row[1], row[2].split("|")[-1].split(":")[-1]) for row in msi_table(msi, "Directory")}

    def path(directory):
        parts = []
        while directory in directories and directories[directory][0]:
            parts.append(directories[directory][1])
            directory = directories[directory][0]
        return "/".join(part for part in reversed(parts) if part != ".")

    components = {row[0]: row[2] for row in msi_table(msi, "Component")}
    media = sorted((int(row[1]), row[3]) for row in msi_table(msi, "Media"))
    files = {}
    for row in msi_table(msi, "File"):
        sequence = int(row[7])
        cabinet = next(name for last, name in media if sequence <= last)
        full = f"{path(components[row[1]])}/{row[2].split('|')[-1]}"
        if full.startswith(WINPE_ROOT):
            files[full[len(WINPE_ROOT):]] = (row[0], cabinet)
    return files


def adk_files(cache):
    """the add-on's files we need, in the cache: (version, folder). Downloads only what a version lacks"""
    version, base, packages = adk_release(cache)
    folder = Path(cache) / "adk" / version
    missing = {title: [path for path in paths if not (folder / path).is_file()] for title, paths in ADK_PACKAGES.items()}
    missing = {title: paths for title, paths in missing.items() if paths}
    if not missing:
        log(f"ADK Windows PE add-on {version}: in the cache")
        return version, folder
    log(f"ADK Windows PE add-on {version}: downloading")
    with tempfile.TemporaryDirectory(dir=Path(cache)) as temporary:
        work = Path(temporary)
        for title, paths in missing.items():
            if title not in packages:
                raise BaseError(f"the add-on {version} has no package {title}")
            listed = {Path(name).name: (name, sha1, size) for name, sha1, size in packages[title]}
            msi_name = next(name for name in listed if name.endswith(".msi"))
            msi = download(base + urllib.parse.quote(listed[msi_name][0]), work / msi_name, listed[msi_name][1])
            files = msi_files(msi)
            for path in paths:
                if path not in files:
                    raise BaseError(f"the add-on {version} has no {path}")
            for cabinet in sorted({files[path][1] for path in paths}):
                name, sha1, size = listed[cabinet]
                cab = download(base + urllib.parse.quote(name), work / cabinet, sha1, size)
                for path in paths:
                    key, in_cabinet = files[path]
                    if in_cabinet == cabinet:
                        extract_cab(cab, work, [key])
                        (folder / path).parent.mkdir(parents=True, exist_ok=True)
                        shutil.move(work / key, folder / path)
                cab.unlink()
    (folder / "release.json").write_text(json.dumps({"version": version, "source": base}, indent=1))
    return version, folder


# --- the cumulative update ----------------------------------------------------------------------------------------

def catalog_search(query):
    """[(update id, title, classification, date, size)] of a Microsoft Update Catalog search"""
    page = fetch_text(CATALOG + "Search.aspx?q=" + urllib.parse.quote(query))
    rows = []
    for match in re.finditer(r'<tr id="([0-9a-f-]{36})_R\d+"(.*?)</tr>', page, re.S):
        cells = [html.unescape(re.sub(r"<[^>]+>", "", cell)).strip()
                 for cell in re.findall(r"<td[^>]*>(.*?)</td>", match.group(2), re.S)]
        cells = [cell for cell in cells if cell]
        if len(cells) >= 5:
            rows.append((match.group(1), cells[0], cells[2], cells[3], cells[-1]))
    return rows


def catalog_files(update_id):
    """the download URLs of a catalog update"""
    body = urllib.parse.urlencode({"updateIDs": json.dumps(
        [{"size": 0, "languages": "", "uidInfo": update_id, "updateID": update_id}])}).encode()
    page = fetch_text(CATALOG + "DownloadDialog.aspx", body)
    return sorted(set(re.findall(r"https?://[^'\"\s]+\.(?:msu|cab)", page)))


def sha1_from_name(url):
    """the catalog's file names end in the file's SHA1: windows11.0-kb5043080-x64_<sha1>.msu"""
    match = re.search(r"_([0-9a-f]{40})\.(?:msu|cab)$", url)
    return match.group(1) if match else None


def latest_lcu(include_preview=False, kb=None):
    """{kb, build, month, title, files: [url]} of the newest LCU (security releases only, unless include_preview),
    or of the LCU `kb` (e.g. "KB5043080")"""
    if kb:
        rows = catalog_search(kb)
    else:
        # a search shows 25 results, not by date: also search this month's and last month's by name
        today = datetime.date.today()
        last = (today.replace(day=1) - datetime.timedelta(days=1))
        rows = {row[0]: row for query in [f"{today:%Y-%m} {LCU_QUERY}", f"{last:%Y-%m} {LCU_QUERY}", LCU_QUERY]
                for row in catalog_search(query)}.values()
    found = []
    for update_id, title, classification, date, _ in rows:
        match = LCU_TITLE.match(title)
        if not match or (kb and match.group(2).upper() != kb.upper()):
            continue
        if not kb and classification != "Security Updates" and not include_preview:
            continue
        build = tuple(int(part) for part in match.group(3).split(".")) if match.group(3) else ()
        found.append(((match.group(1), build, update_id), match, title))
    if not found:
        raise BaseError(f'the Update Catalog lists no "{LCU_QUERY}"' + (f" {kb}" if kb else ""))
    (_, _, update_id), match, title = max(found, key=lambda entry: entry[0])
    files = catalog_files(update_id)
    if not files:
        raise BaseError(f"the Update Catalog offers no files for {title}")
    return {"kb": match.group(2).upper(), "build": match.group(3) or match.group(2).upper(), "month": match.group(1),
            "title": title, "files": files}
