# Bug report: fbwf.sys — a renamed file of a WIM-booted Windows PE opens as another file, or not at all

For Microsoft (Feedback Hub: category "Developer Platform" or "Windows Recovery"; or a support case). Written from
our analysis; the offsets refer to the build below.

## Summary

In Windows PE / WinRE booted from a WIM (X: = the boot image through WimFsf, with the File-Based Write Filter
fbwf.sys on top), renaming, moving or hard-linking a file whose data still comes from the WIM corrupts that file's
name entry in FBWF. Afterwards the file is listed under its new name, but opening it

- fails with ERROR_FILE_NOT_FOUND (2), ERROR_PATH_NOT_FOUND (3) or ERROR_INVALID_NAME (123), or
- succeeds but every read fails (ERROR_INVALID_FUNCTION, 1), or
- succeeds and returns **the content of a different file**, or
- by chance works.

Which of these happens changes from boot to boot and from file to file.

Cause: when FBWF records the "original path" of the file (so it can reopen the WIM file later), it stores the newly
allocated, **uninitialized** pool buffer in the entry *before* filling it, and the function that fills it reads that
same field as its source. The stored path is therefore leftover pool memory.

## Affected build

- fbwf.sys 10.0.26100.9444 (SHA-256 0fda9edfcfaf973292e0ed836f5b6df313738d956ac9daeefa041c9437115eb6), from
  Winre.wim of Windows 11 (build 26300, en-us, x64), with wimfsf.sys 10.0.26100.1.
- Other builds not checked.

## Steps to reproduce

1. Take any WinPE/WinRE WIM and add a few test files that nothing opens during boot, e.g. with DISM:
   `dism /Mount-Wim /WimFile:boot.wim /Index:1 /MountDir:m`, copy files `X:\t\a.bin`, `X:\t\b.bin`, `X:\t\c.bin`
   (any content, e.g. 1 MB each, different contents), `dism /Unmount-Wim /MountDir:m /Commit`.
2. Boot it (ISO or PXE/RAM disk) and run in cmd.exe, without reading the files first:
   ```
   ren X:\t\a.bin a2.bin
   move X:\t\b.bin X:\t\b2.bin
   mkdir X:\n & move X:\t\c.bin X:\n\c.bin
   type X:\t\a2.bin >nul & echo %errorlevel%
   type X:\t\b2.bin >nul & echo %errorlevel%
   type X:\n\c.bin >nul & echo %errorlevel%
   ```
3. `dir` lists all three under their new names; opening them fails in most boots (repeat the boot a few times).
   Copying the file (`copy`) instead of renaming it always works.

Results of 9 runs (3 boots × 3 file sets) with a probe program: renaming in the same folder, moving to another
folder, SetFileInformationByHandle(FileRenameInfo / FileRenameInfoEx with POSIX semantics), NtSetInformationFile,
ReplaceFileW and replacing an existing file all fail in nearly every run (with the varying errors above, and in some
runs wrong content). A hard link (CreateHardLinkW) of an image file breaks the link **and the original name**.
File size, compression, attributes and security descriptors make no difference; images built with DISM and with
other tools behave the same. Control cases that always work: CopyFileW; renaming a file created in the PE; renaming
while a handle to the file is open (FBWF then reuses its existing handle on the WIM file and never uses the stored
path), or right after the file was read once (the cache still holds a file object).

## Analysis

`FbwfGetOriginalPath(entry, buffer, size, needed)` builds the path of `entry` from its parent chain. For each
component it uses `entry+8` (the stored original path) if that field is non-null, and then stops, treating it as the
complete path; otherwise it uses the component's current name.

`FbwfPreSetInformation` (0x1400073c0), when a rename etc. hits an entry with `entry+8 == NULL`
(around 0x140008183–0x1400081ae):

```
FbwfGetOriginalPath(entry, NULL, 0, &size);      // size pass: fine
buffer = FbwfAlloc(size);                        // ExAllocatePool2(0x42 = nonpaged | POOL_FLAG_UNINITIALIZED)
*(PWSTR*)(entry + 8) = buffer;                   // stored FIRST
FbwfGetOriginalPath(entry, buffer, size, NULL);  // fill pass: reads entry+8 = buffer itself as the source,
                                                 // copies the uninitialized buffer onto itself
```

The same sequence is in both functions named `FbwfDeleteEntry` (0x1400155f8, around 0x140015641/0x14001564a, and
0x140015740), which run when one name of a hard-linked file is deleted.

Later, when no FBWF open of the file exists, `FbwfOpenOnDiskFile` (0x140010f08) takes the path from
`FbwfGetOriginalPath` and calls `FltCreateFile` on WimFsf with it: with the garbage path the open fails, opens a
directory (reads then fail), or opens another file of the image.

For comparison, `FbwfPreCreate` (0x1400053e0) and `FbwfFileOperation` (0x14000ec88) do it correctly: they allocate
a separate buffer, zero it, fill it, and only then use it.

## Suggested fix

In the three places, fill the buffer before publishing it:

```
FbwfGetOriginalPath(entry, NULL, 0, &size);
buffer = FbwfAlloc(size);
if (!buffer) ...;
FbwfGetOriginalPath(entry, buffer, size, NULL);  // entry+8 is still NULL here
*(PWSTR*)(entry + 8) = buffer;
```

## Impact

- Any WinPE-based tool that renames, moves or replaces files of its own boot image (installers, recovery and
  scanning tools, scripts) can fail at random or, worse, silently read another file's content.
- Uninitialized kernel pool memory is used as a file path (whether this has security relevance is for Microsoft to
  judge; we did not look into it).
- Workaround for tools: copy instead of rename; never hard-link files of the image.
