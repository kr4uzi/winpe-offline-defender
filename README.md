# winpe-offline-defender

A Windows PE image that scans a PC with Microsoft Defender while its Windows is not running: an offline virus
scan, booted over the network (wimboot) or from a USB stick. It is made of Microsoft's Windows PE (from the
Windows ADK, with the current cumulative update) and Defender's own offline scanner from a Windows 10/11 ISO
(`OfflineScannerShell.exe`, the scanner behind *Windows Security → Microsoft Defender Offline scan*).

What this repository adds:

- **defender-offline.exe** is the image's shell. It asks whether to run a quick or a full scan
  (a quick scan starts by itself after 30 seconds, unless a BitLocker drive is locked: then it asks for the
  recovery key and waits), with an estimate of how long a full scan takes. It then hands
  over to Microsoft's scan console and shows what was found. A quarantined file can be restored from there (for a
  false positive). Afterwards the PC restarts.
- **sighook.dll** gives Microsoft's scanner two abilities it does not have on its own: current definitions without
  an internet connection, and a full scan (it always scans quickly).
- **scripts/build-base.py** makes the Windows PE the image is built on, from Microsoft's downloads, monthly.
- **scripts/build-wim.py** builds the bootable image from it and an ISO.
- **scripts/update-definitions.py** keeps the latest definitions ready for a PXE server, as a scheduled job.

```
┌ Offline virus scan ─────────────────────────────────────────────┐
│ Windows installation:  Windows 11 Pro, build 26300 (C:)         │
│ Definitions:           1.467.143.0  (2026-12-23)                │
│                                                                 │
│ Which scan should be run?                                       │
│  (•) Quick scan                                                 │
│      Autostart locations, system folders and running programs.  │
│      Takes a few minutes.                                       │
│  ( ) Full scan                                                  │
│      All files on all drives. Estimated about 10 min.           │
│                                                                 │
│ Quick scan starts automatically in 27 s.                        │
│                                        [ Start scan ] [ Cancel ]│
└─────────────────────────────────────────────────────────────────┘
```

It scans Windows 7 to 11 (Windows 7 needs the `Offreg.dll` the build puts next to the scanner). The image itself is
Windows PE 11 (build 26100, the Windows of 24H2), so it boots where Windows 11 24H2 boots.

## How it works

Microsoft's scanner reads its definitions from a package named `mpam-fex64.exe` in the
folder given by `-sigPath`. The step that copies them, however, expects a folder in that same setting and fails with
`0x800700B7` for the package. sighook.dll, loaded into the scanner before it starts, hooks the scanner's import of
`SetEnvironmentVariableW` and points the setting at the folder with the unpacked definitions. A second hook,
on `mpclient!MpScanStart`, turns the quick scan into a full one when that was chosen. Nothing else is changed;
the scan, its default actions (quarantine, removal) and its console are Microsoft's.

The scanner keeps its data on the scanned Windows, in `C:\Windows\Microsoft Antimalware`: the quarantine, and the
logs in `Support` (`msssWrapper.log`, from which defender-offline.exe reads the result, plus `defender-offline.log`
and `sighook.log`). This quarantine is the offline scanner's own, whatever antivirus the scanned Windows runs: the
file is moved out of its folder into it. Windows Security lists what an offline scan found under *Protection history*
("Detected using Microsoft Defender Antivirus (offline scan)", status *Quarantined*, from
`ProgramData\Microsoft\Windows Defender\Scans\History\Service\CallistoHistory`), but offers no action for it, and
`MpCmdRun -Restore -ListAll` in Windows does not list it: restoring works from this image only
(`MpCmdRun.exe -Restore`, behind the *Restore file* button).

Defender in Windows has the same definitions and finds a restored file again as soon as it is opened (a file in
the Startup folder: at the next logon), then quarantines it again. So *Restore file* also excludes exactly that
file from Defender's scans, after a warning: an excluded file is not scanned any more, and malware put at that path
later is not detected there. The exclusion goes into the scanned Windows' registry, where
`Add-MpPreference -ExclusionPath` puts it (`SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths`); Windows
Security lists it under *Virus & threat protection settings → Exclusions*, where it can be removed again. From
Windows 10 1703, the next logon of an administrator (HKLM `RunOnce`) opens that list (`windowsdefender://exclusions/`)
as soon as Defender has started (`Get-MpComputerStatus` reports `AMServiceEnabled`; opened before that, Windows
Security showed *Page not available*). A hidden PowerShell checks every 2 s; it opens nothing if Defender is turned
off or passive or Security Center has another antivirus on, and gives up after 5 minutes. The exclusion is for
Defender only: another antivirus may quarantine the file again, the restore dialog says so.

Windows 7's own Windows Defender finds spyware only: there, the exclusion goes to Microsoft Security Essentials
(`SOFTWARE\Microsoft\Microsoft Antimalware\Exclusions\Paths`, *Settings → Excluded files and locations*) if it is
installed (its window opens at the next administrator logon), and nothing is excluded otherwise. (Not tested on
Windows 7.)

`MpCmdRun -Restore -FilePath` restores every quarantine entry of that path: a file quarantined by several scans
comes back as `name`, `name.0000`, ….

### BitLocker

Booted from this image, a PC's TPM does not hand out the key of a BitLocker drive (the boot chain is a different
one), so an encrypted Windows drive stays locked: nothing on it can be read or scanned. defender-offline.exe asks
BitLocker's WMI provider (`Win32_EncryptableVolume`, which WinPE-WMI and WinPE-SecureStartup add) for every fixed volume's state. For each
locked one, the start screen asks for its 48-digit recovery key, showing the key's ID (the first 8 characters, as
Windows' own recovery screen does) and where the key may be (aka.ms/myrecoverykey, a printout or saved file, the
PC's administrator). The key may be typed with or without dashes; its format and the check digits of each group are
tested before BitLocker gets it (`UnlockWithNumericalPassword`). Once a drive is unlocked, its Windows is looked for
again and the scan goes on as usual. *Scan without this drive* leaves a drive locked and out of the scan, which the
start and result screens say. With a locked drive there is no countdown: the scan waits for the person in front of
the PC. The log names each drive's state, the key ID and whether the unlock worked, never the key itself.

Layout in the image:

```
X:\Windows\System32\winpeshl.ini           starts X:\DefenderOffline\defender-offline.exe
X:\DefenderOffline\defender-offline.exe
X:\DefenderOffline\sighook.dll
X:\DefenderOffline\Scanner\                 OfflineScannerShell.exe, the Defender platform files, Offreg.dll
X:\DefenderOffline\Definitions\unpacked\    built-in definitions (optional)
```

### Definitions

The scanner uses, in this order:

1. definitions that wimboot put into `X:\Windows\System32` (mpengine.dll and the four `.vdm` files): a PXE server
   hands out the latest ones on each boot, see below. The scanner takes them straight from System32 (sighook lets
   it copy only the definition files of that folder), so they cost no RAM disk space. They are deliberately not
   moved into a folder of their own: in Windows PE, renaming a file of the boot image is broken (`fbwf.sys` stores an
   uninitialized "original path" for it, so the file then opens as another file, or not at all);
2. definitions built into the image (`build-wim.py --definitions` or `--download-definitions`);
3. otherwise the definitions of the Windows being scanned, however old.

## Build

Requirements: CMake 3.30+, Ninja, mingw-w64 with GCC 16 (C++23), and Boost 1.86+ headers. Boost is header-only
here (Asio); the executables need no DLLs besides Windows' own.

Expose only the `boost` directory to the cross compiler. On Linux, from the distribution's Boost package:

```sh
mkdir -p build/boost-headers
ln -sfn /usr/include/boost build/boost-headers/boost
```

On macOS, Homebrew builds all of Boost from source where it has no bottle, which takes long and is not needed.
The headers of the release archive are enough (`brew fetch boost` downloads it, too):

```sh
mkdir -p build/boost && tar -xf boost-1.92.0-b2-nodocs.tar.xz -C build/boost --strip-components=1 boost-1.92.0/boost
mkdir -p build/boost-headers && ln -sfn ../boost/boost build/boost-headers/boost
```

Then:

```sh
cmake --preset mingw && cmake --build --preset mingw          # build/mingw: x64
cmake --preset host && cmake --build --preset host && ctest --preset host
```

The tests run on Linux and macOS: they link the application logic against `tests/fake.cpp` instead of the Windows
code. `DEFENDER_OFFLINE_BOOST_ROOT` (`-D`) points to another header tree. On Windows, the `windows`
preset builds with Visual Studio 2022 and vcpkg (`VCPKG_ROOT`); the
[Build Windows workflow](.github/workflows/build-windows.yml) runs them. **MSVC has not been tested here.**

## The Windows PE base

The image is built on `winpe-base.wim`: the Windows PE of the Windows ADK (the *Windows PE add-on*, build 26100) with
WinPE-WMI and WinPE-SecureStartup (and their en-us resources) for BitLocker, and the current cumulative update for
Windows 11 24H2. `scripts/build-base.py` makes it from Microsoft's downloads, with nothing but QEMU:

```sh
scripts/build-base.py            # the newest add-on and security update; builds only when one of them is new
scripts/build-base.py --force    # build again anyway
```

Adding packages to a Windows image takes DISM, and DISM takes Windows: the Windows here is the same Windows PE. The
script downloads the add-on's Windows PE, optional components and boot files (only the files needed, from the
add-on's installer manifest, SHA1-checked), finds the cumulative update in the Microsoft Update Catalog (and the
checkpoint update it builds on; the catalog's file names carry their SHA1), and puts the update on a CD image. It
then boots the add-on's plain winpe.wim in QEMU (with wimboot) with a blank scratch disk, an output disk and that
CD. [`scripts/base/build.cmd`](scripts/base/build.cmd) runs there unattended: DISM applies a second copy of
winpe.wim to the scratch disk, adds the components and the update (DISM takes the checkpoint update from the same
folder; the update brings its servicing stack, which DISM installs into the image first and then services the
image with), cleans up the superseded files
(`/StartComponentCleanup /ResetBase`) and captures the result to the output disk. (DISM cannot mount an image in
Windows PE here: *Access is denied*, even read-only; applying and capturing does the same.) Progress goes to the
serial port, which the script shows. The cache (`--cache`, default `~/.cache/winpe-offline-defender`):

```
adk/10.1.26100.9457/              winpe.wim, the optional components, BCD and boot.sdi of the add-on
lcu/26100.10251/lcu.iso           the cumulative update (about 5 GB)
logs/<base>/                      build.log, DISM's logs, the package list, the serial output
base/winpe-base-10.1.26100.9457-26100.10251.wim (+ .json: versions, update, build time)
base/latest.wim                   -> the newest
```

After a build, the cache keeps only the update and add-on it used and the two newest bases (`--keep N`). Disk:
the update's CD is on the disk once (it is made with placeholders that the download then fills); a build needs
more on top in `--work`: 9.6 GB at most with the update of December 2026 (KB5143579, 26100.10251). That build took
10 minutes on a Mac (QEMU with hvf, 4 CPUs) once the downloads were cached; the base is about 600 MB.

Needs `qemu-system-x86_64` (hvf on macOS, KVM on Linux, else very slow), `wimlib-imagex`, `cabextract` (or 7-Zip),
`msiinfo` (msitools), mtools, and for the CD `hdiutil` (macOS) or `genisoimage`/`mkisofs` (Linux). The build PE gets
4 GB of RAM (`--memory`). Other options: `--kb KB…` takes another cumulative update, `--preview` also non-security
ones, `--no-update` leaves the base at 26100.1, `--work DIR` puts the build's disks elsewhere.

The ADK's winpe.wim is build 26100.1 (April 2024), whatever the add-on's version: without the update the image
would run that. The base is only as current as its last build. Microsoft publishes the cumulative update on the
second Tuesday of a month, so rebuild after it, e.g. monthly with a timer (definitions are a separate, much more
frequent update, see below; the base needs no rebuild for them):

```ini
# /etc/systemd/system/defender-base.service
[Unit]
Description=Build the Windows PE base of Defender Offline
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
User=pxe
ExecStart=/usr/bin/python3 -I /opt/winpe-offline-defender/scripts/build-base.py --cache /srv/pxe/defender-base
```

```ini
# /etc/systemd/system/defender-base.timer
[Unit]
Description=Build the Windows PE base of Defender Offline

[Timer]
# a few days after Patch Tuesday (the second Tuesday)
OnCalendar=*-*-15 04:00
Persistent=true
RandomizedDelaySec=1h

[Install]
WantedBy=timers.target
```

```sh
systemctl enable --now defender-base.timer
systemctl start defender-base.service     # on demand
```

The user needs `/dev/kvm` (group `kvm`). A new base does not change the image by itself: build-wim.py has to run
again (for example as a second `ExecStart=` line of the same service, with
`--base /srv/pxe/defender-base/base/latest.wim`).

The ADK's license allows Windows PE "for purposes of installing and recovering Windows operating system software",
not as a general operating system. Check that your use fits its terms.

## Make the image

Needs Python 3, `wimlib-imagex` (`brew install wimlib`, `apt install wimtools`), and to read the ISO `hdiutil`
(macOS) or 7-Zip (`7zz`/`7z`). Unpacking definitions needs `bsdtar`, `cabextract` or 7-Zip.

```sh
scripts/build-wim.py Win11_25H2_English_x64.iso defender-offline.wim
```

It takes the newest base from build-base.py's cache (`--base FILE` another one); from the ISO it takes Defender's
offline scanner and `offreg.dll` only.

The image is x64 only: it is meant for current machines (UEFI, Secure Boot, NVMe, Windows 10/11). Older and
32-bit machines are better served by a Windows 7 based tool such as DaRT 7's System Sweeper. Options:

- `--definitions PATH` builds in definitions: a package (`mpam-fe.exe`, `mpam-fex64.exe`) or a folder with its
  unpacked files. `--download-definitions` builds in the latest ones from Microsoft. Without either, the image
  has none of its own.
- `--base FILE` builds on another Windows PE base than the newest of build-base.py.
- `--index N` takes the files from another image of `install.wim` (default 1).
- `--build DIR` takes defender-offline.exe and sighook.dll from elsewhere.
- `--overlay DIR` copies a folder's contents into the image last (repeatable): for tests, or extra drivers.

For wimboot, the image needs `bootmgr`, `boot/bcd` and `boot/boot.sdi`; they are on the same ISO.

The image needs at least 2 GB of RAM, and 2 GB is tight: Windows PE holds the whole image in memory, here about
700 MB with definitions. Measured in a VM on the base with the update of December 2026 (quick scan, EICAR
quarantined and restored): memory committed peaked at 1.74 GB of 2 GB (190 MB left) and at about 2 GB of 4 GB.
That is why build-wim.py leaves the update's manifests (`Windows\servicing\MumX`, about 130 MB, only needed to
service the image again) out of the image: with them, the scan engine did not load at 2 GB (`0x80501002`), as with
the image built on Windows RE before.

## Definitions on a PXE server

`scripts/update-definitions.py` keeps the latest definitions unpacked:

```
/srv/pxe/defender/x64/1.467.143.0/   mpengine.dll mpasbase.vdm mpasdlta.vdm mpavbase.vdm mpavdlta.vdm
/srv/pxe/defender/x64/current -> 1.467.143.0
```

Each run asks Microsoft for the current version (two small requests, the download link names it) and downloads
the package (about 230 MB) only when it is new. `current` changes in one step once a version is complete, and the
previous version is kept (`--keep`), so a client never gets a mixed set. It updates x64 only unless
`--arch` says otherwise (`--arch x86` for the 32-bit definitions of other tools).

As a systemd timer (the example user `pxe` must be able to write the folder):

```ini
# /etc/systemd/system/defender-definitions.service
[Unit]
Description=Update the Microsoft Defender definitions for PXE
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
User=pxe
ExecStart=/usr/bin/python3 -I /opt/winpe-offline-defender/scripts/update-definitions.py /srv/pxe/defender
```

```ini
# /etc/systemd/system/defender-definitions.timer
[Unit]
Description=Update the Microsoft Defender definitions for PXE

[Timer]
OnBootSec=5min
OnUnitActiveSec=4h
RandomizedDelaySec=15min

[Install]
WantedBy=timers.target
```

```sh
systemctl enable --now defender-definitions.timer
```

Microsoft publishes new definitions several times a day. In iPXE, wimboot puts each `initrd` with a name into
`X:\Windows\System32`, where defender-offline.exe picks the definitions up:

```
kernel wimboot
initrd bootmgr                                    bootmgr
initrd boot/bcd                                   BCD
initrd boot/boot.sdi                              boot.sdi
initrd defender-offline.wim                       boot.wim
initrd defender/x64/current/mpengine.dll          mpengine.dll
initrd defender/x64/current/mpasbase.vdm          mpasbase.vdm
initrd defender/x64/current/mpasdlta.vdm          mpasdlta.vdm
initrd defender/x64/current/mpavbase.vdm          mpavbase.vdm
initrd defender/x64/current/mpavdlta.vdm          mpavdlta.vdm
boot
```

## Limits

- Microsoft's scanner has no interactive mode in Windows PE anymore: it needs a user interface
  (`msascui.exe`) that no longer ships. The scan always runs with Microsoft's default actions.
- A quick scan covers autostart locations, system folders and running programs only: a threat elsewhere on the
  disk takes a full scan.
- The full-scan estimate counts the files on the NTFS drives (from the master file table) and measures the read
  speed of the disk; its time per file and per byte are first guesses. Each full scan logs its numbers and
  duration (`full scan calibration` in `defender-offline.log`) to improve them.
