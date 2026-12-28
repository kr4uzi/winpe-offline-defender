"""Microsoft Defender definitions packages: download, unpack, version. Used by build-wim.py and update-definitions.py.

A definitions package (mpam-fe.exe, which Microsoft also names mpam-fex64.exe for x64) is a cabinet. The scanner
needs five files of it: mpengine.dll and the four *.vdm files. Its installer (MpSigStub.exe) is not needed.
"""

import re
import shutil
import struct
import subprocess
import urllib.parse
import urllib.request
from pathlib import Path

FILES = ["mpengine.dll", "mpasbase.vdm", "mpasdlta.vdm", "mpavbase.vdm", "mpavdlta.vdm"]
ARCHITECTURES = ["x64", "x86"]
# the name the offline scanner of an architecture looks for
PACKAGE_NAMES = {"x64": "mpam-fex64.exe", "x86": "mpam-fe.exe"}

# Microsoft's link for a manual definitions update: it redirects to the current package, and the URL it redirects to
# names the version (...&packageVersion=1.467.143.0&...)
DOWNLOAD_URL = "https://go.microsoft.com/fwlink/?LinkID=121721&arch={arch}"
USER_AGENT = "winpe-offline-defender"
TIMEOUT = 60


class DefinitionsError(Exception):
    pass


def _request(url, method):
    return urllib.request.Request(url, method=method, headers={"User-Agent": USER_AGENT})


def latest(arch):
    """(version, url) of the package Microsoft offers now, without downloading it"""
    with urllib.request.urlopen(_request(DOWNLOAD_URL.format(arch=arch), "HEAD"), timeout=TIMEOUT) as response:
        url = response.geturl()
    query = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
    version = query.get("packageVersion", [None])[0]
    if not version or not re.fullmatch(r"\d+(\.\d+){3}", version):
        raise DefinitionsError(f"the download link for {arch} redirects to {url}, which names no package version")
    return version, url


def download(url, target):
    """the package at `url` into the file `target`"""
    partial = target.with_name(target.name + ".part")
    with urllib.request.urlopen(_request(url, "GET"), timeout=TIMEOUT) as response, open(partial, "wb") as file:
        expected = response.headers.get("Content-Length")
        shutil.copyfileobj(response, file, 1 << 20)
    if expected is not None and partial.stat().st_size != int(expected):
        partial.unlink()
        raise DefinitionsError(f"the download of {url} ended early")
    partial.replace(target)


def _tool(*names):
    for name in names:
        path = shutil.which(name)
        if path:
            return path
    return None


def unpack(package, target):
    """the five files of the package into the (new) folder `target`"""
    target.mkdir(parents=True)
    bsdtar = _tool("bsdtar")
    cabextract = _tool("cabextract")
    sevenzip = _tool("7zz", "7z")
    if bsdtar:
        command = [bsdtar, "-x", "-f", package, "-C", target, *FILES]
    elif cabextract:
        command = [cabextract, "-q", "-d", target, *[arg for name in FILES for arg in ("-F", name)], package]
    elif sevenzip:
        command = [sevenzip, "e", "-y", f"-o{target}", package, *FILES]
    else:
        raise DefinitionsError("unpacking a definitions package needs bsdtar, cabextract or 7-Zip")
    result = subprocess.run([str(part) for part in command], capture_output=True, text=True)
    missing = [name for name in FILES if not (target / name).is_file()]
    if result.returncode != 0 or missing:
        details = (result.stderr or result.stdout).strip()
        raise DefinitionsError(f"{package} is no definitions package" + (f" (it has no {', '.join(missing)})" if missing else "")
                               + (f": {details}" if details else ""))


def complete(folder):
    return all((folder / name).is_file() for name in FILES)


def file_version(path):
    """the file version of a PE file (the *.vdm files are PE files too), or None"""
    data = Path(path).read_bytes()
    start = data.find("VS_VERSION_INFO".encode("utf-16-le"))
    fixed = data.find(struct.pack("<I", 0xFEEF04BD), start) if start >= 0 else -1
    if fixed < 0:
        return None
    high, low = struct.unpack_from("<II", data, fixed + 8)
    return f"{high >> 16}.{high & 0xFFFF}.{low >> 16}.{low & 0xFFFF}"


def version(folder):
    """the version of an unpacked set: the delta files carry it"""
    for name in ["mpavdlta.vdm", "mpasdlta.vdm", "mpavbase.vdm"]:
        found = file_version(Path(folder) / name)
        if found:
            return found
    return None
