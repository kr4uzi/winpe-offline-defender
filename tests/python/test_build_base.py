"""Tests of scripts/winpe_base.py and scripts/build-base.py that need no network, no Windows and no QEMU."""

import importlib.util
import shutil
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

SCRIPTS = Path(__file__).resolve().parents[2] / "scripts"


def load(name, file):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / file)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


import sys  # noqa: E402

sys.path.insert(0, str(SCRIPTS))
base = load("winpe_base", "winpe_base.py")
build_base = load("build_base", "build-base.py")

SHA1 = "16114f4c9d6d0654c57d06cad1034f866d0f7c0a"


def row(update_id, title, classification="Security Updates"):
    return (update_id, title, classification, "12/9/2026", "4583.6 MB")


CATALOG = [
    row("00000000-0000-0000-0000-000000000001",
        "2026-12 Cumulative Update for Windows 11, version 24H2 for x64-based Systems (KB5143579) (26100.10251)"),
    row("00000000-0000-0000-0000-000000000002",
        "2026-12 Cumulative Update for Windows 11, version 24H2 for x64-based Systems (KB5143899) (26100.10253)",
        "Updates"),
    row("00000000-0000-0000-0000-000000000003",
        "2026-11 Cumulative Update for Windows 11, version 24H2 for x64-based Systems (KB5140000) (26100.10100)"),
    row("00000000-0000-0000-0000-000000000004",
        "2026-12 Cumulative Update for Windows 11, version 24H2 for arm64-based Systems (KB5143579) (26100.10251)"),
    row("00000000-0000-0000-0000-000000000005",
        "2026-12 Cumulative Update for Microsoft server operating system version 24H2 for x64-based Systems (KB5143579)"),
    row("00000000-0000-0000-0000-000000000006",
        "2024-09 Cumulative Update for Windows 11 Version 24H2 for x64-based Systems (KB5043080)"),
    row("00000000-0000-0000-0000-000000000007",
        "2026-12 Cumulative Update for .NET Framework 3.5 and 4.8.1 for Windows 11, version 24H2 for x64 (KB5140001)"),
]


class LatestLcu(unittest.TestCase):
    def lookup(self, *args, **kwargs):
        files = {"00000000-0000-0000-0000-000000000001": [f"https://example.invalid/windows11.0-kb5143579-x64_{SHA1}.msu"]}
        with mock.patch.object(base, "catalog_search", return_value=CATALOG), \
                mock.patch.object(base, "catalog_files", side_effect=lambda update_id: files.get(update_id, ["x.msu"])):
            return base.latest_lcu(*args, **kwargs)

    def test_newest_security_update_of_windows_11_x64(self):
        lcu = self.lookup()
        self.assertEqual((lcu["kb"], lcu["build"], lcu["month"]), ("KB5143579", "26100.10251", "2026-12"))
        self.assertEqual(lcu["files"], [f"https://example.invalid/windows11.0-kb5143579-x64_{SHA1}.msu"])

    def test_preview_updates_only_when_asked_for(self):
        self.assertEqual(self.lookup(True)["kb"], "KB5143899")

    def test_a_given_kb_also_with_an_old_title(self):
        lcu = self.lookup(kb="kb5043080")
        self.assertEqual((lcu["kb"], lcu["build"], lcu["month"]), ("KB5043080", "KB5043080", "2024-09"))

    def test_no_update(self):
        with mock.patch.object(base, "catalog_search", return_value=CATALOG[3:5]):
            with self.assertRaises(base.BaseError):
                base.latest_lcu()

    def test_sha1_from_the_file_name(self):
        self.assertEqual(base.sha1_from_name(f"https://x/windows11.0-kb5143579-x64_{SHA1}.msu"), SHA1)
        self.assertIsNone(base.sha1_from_name("https://x/windows11.0-kb5143579-x64.msu"))


class MsiFiles(unittest.TestCase):
    def test_paths_and_cabinets(self):
        root = base.WINPE_ROOT.rstrip("/").split("/")
        directories = [["TARGETDIR", "", "SourceDir"]]
        parent = "TARGETDIR"
        for index, name in enumerate(root):
            directories.append([f"d{index}", parent, f"short~1|{name}"])
            parent = f"d{index}"
        directories += [["amd64", parent, "amd64"], ["ocs", "amd64", "WinPE_OCs"], ["enus", "ocs", "en-us"],
                        ["other", "TARGETDIR", "Other"]]
        tables = {
            "Directory": directories,
            "Component": [["c1", "{1}", "ocs", "0", "", ""], ["c2", "{2}", "enus", "0", "", ""],
                          ["c3", "{3}", "other", "0", "", ""]],
            "Media": [["1", "10", "", "first.cab", "", ""], ["2", "20", "", "second.cab", "", ""]],
            "File": [["f1", "c1", "WINPE-~1.CAB|WinPE-WMI.cab", "1", "", "", "0", "3"],
                     ["f2", "c2", "WinPE-WMI_en-us.cab", "1", "", "", "0", "15"],
                     ["f3", "c3", "readme.txt", "1", "", "", "0", "20"]],
        }
        with mock.patch.object(base, "msi_table", side_effect=lambda msi, name: tables[name]):
            files = base.msi_files("x.msi")
        self.assertEqual(files, {"amd64/WinPE_OCs/WinPE-WMI.cab": ("f1", "first.cab"),
                                 "amd64/WinPE_OCs/en-us/WinPE-WMI_en-us.cab": ("f2", "second.cab")})


class BuildPeFiles(unittest.TestCase):
    def test_cpio_for_wimboot(self):
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary) / "source"
            source.write_bytes(b"12345")
            archive = Path(temporary) / "initrd.cpio"
            build_base.write_cpio(archive, {"boot.wim": source, "winpeshl.ini": b"[LaunchApps]\r\n"})
            data = archive.read_bytes()
        entries, offset = [], 0
        while True:
            self.assertEqual(data[offset:offset + 6], b"070701")
            fields = [int(data[offset + 6 + 8 * i:offset + 14 + 8 * i], 16) for i in range(13)]
            size, name_size = fields[6], fields[11]
            name = data[offset + 110:offset + 110 + name_size - 1].decode()
            offset += 110 + name_size
            offset += -offset % 4
            entries.append((name, data[offset:offset + size]))
            offset += size
            offset += -offset % 4
            if name == "TRAILER!!!":
                break
        self.assertEqual(offset, len(data))
        self.assertEqual(entries, [("boot.wim", b"12345"), ("winpeshl.ini", b"[LaunchApps]\r\n"), ("TRAILER!!!", b"")])

    def test_placeholders_in_a_cd_image(self):
        with tempfile.TemporaryDirectory() as temporary:
            image = Path(temporary) / "lcu.iso"
            with open(image, "wb") as file:
                file.truncate(16 * 2048)
                for offset, name in [(3 * 2048, "a.msu"), (5000, "b.msu"), (7 * 2048, "b.msu")]:
                    file.seek(offset)
                    file.write(build_base.placeholder(name))
            self.assertEqual(build_base.find_placeholders(image, ["a.msu", "b.msu"]), {"a.msu": 6144, "b.msu": 14336})
            with self.assertRaises(SystemExit):
                build_base.find_placeholders(image, ["a.msu", "c.msu"])

    def test_windows_text(self):
        self.assertEqual(build_base.windows_text("a\nb\r\nc\n"), b"a\r\nb\r\nc\r\n")

    def test_guest_script_steps(self):
        script = (SCRIPTS / "base" / "build.cmd").read_text()
        for step in ["/Apply-Image", "/Add-Package", "/Cleanup-Image", "/Capture-Image", "wpeutil shutdown"]:
            self.assertIn(step, script)
        for component in base.OPTIONAL_COMPONENTS:
            self.assertIn(component, script)

    @unittest.skipUnless(shutil.which("mformat") and shutil.which("mcopy"), "needs mtools")
    def test_fat_disk(self):
        with tempfile.TemporaryDirectory() as temporary:
            image = Path(temporary) / "out.img"
            build_base.fat_disk(image, 64 << 20, {"OUTPUT.TAG": b"tag\r\n"})
            with open(image, "rb") as disk:
                mbr = disk.read(512)
            self.assertEqual(mbr[510:], b"\x55\xaa")
            kind, start, sectors = mbr[446 + 4], *struct.unpack_from("<II", mbr, 446 + 8)
            self.assertEqual((kind, start, sectors), (0x0C, 2048, (64 << 20) // 512 - 2048))
            listing = subprocess.run(["mdir", "-b", "-i", f"{image}@@1M", "::/"], capture_output=True, text=True)
            self.assertIn("OUTPUT.TAG", listing.stdout)


if __name__ == "__main__":
    unittest.main()
