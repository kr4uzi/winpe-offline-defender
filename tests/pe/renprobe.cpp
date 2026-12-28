// renprobe.exe - a test for Windows PE, not part of the image: renames, moves and links files of the boot image
// (X: is the image, served by the WIM file system filter WimFsf with the file based write filter FBWF on top) in
// many ways and shows which of the new (and old) names can still be opened and read with the right content.
//
//   renprobe TAG SET [LOG]  runs every case once on the file set SET, checks all names right away and again
//                           after a pause
//
// Each set of files comes with the image (made by a script): X:\a2\SET\t\cNN.bin, X:\a2\SET\wd\cNN.bin,
// X:\a2\SET\dsrc\f.bin, X:\Windows\System32\a2s_SET_cNN.bin, and X:\a2\SET\manifest.txt (path, size, FNV-1a 64
// of each file). Several sets let one boot test at several times after the start.
// Output: one line per case and name on the console, the same with details in LOG (default: <drive of the
// installed Windows>\a2probe\TAG-SET-hhmmss.log, so it can be read after the PE is gone).
#include <windows.h>
#include <winternl.h>

#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <map>
#include <string>
#include <vector>

namespace {
	FILE* logfile = nullptr;

	void out(bool console, const char* format, ...)
	{
		va_list arguments;
		if (console) {
			va_start(arguments, format);
			std::vfprintf(stdout, format, arguments);
			va_end(arguments);
			std::fflush(stdout);
		}
		if (logfile) {
			va_start(arguments, format);
			std::vfprintf(logfile, format, arguments);
			va_end(arguments);
			std::fflush(logfile);
		}
	}

	std::wstring root = L"X:\\a2\\";
	std::wstring sys32 = L"X:\\Windows\\System32\\";
	std::wstring sys32_prefix = L"a2s_";
	std::map<std::wstring, std::pair<std::uint64_t, std::uint64_t>> manifest; // lower-case path -> size, hash

	std::wstring lower(std::wstring text)
	{
		for (auto& c : text)
			c = towlower(c);
		return text;
	}

	void load_manifest()
	{
		auto* file = _wfopen((root + L"manifest.txt").c_str(), L"r");
		if (!file) {
			out(true, "no manifest\n");
			return;
		}
		char line[1024];
		while (std::fgets(line, sizeof line, file)) {
			char path[900];
			unsigned long long size = 0, hash = 0;
			if (std::sscanf(line, "%899s %llu %llx", path, &size, &hash) == 3) {
				auto wide = std::wstring(path, path + std::strlen(path));
				manifest[lower(wide)] = { size, hash };
			}
		}
		std::fclose(file);
	}

	using RtlGetLastNtStatus_t = NTSTATUS(NTAPI*)();
	using NtSetInformationFile_t = NTSTATUS(NTAPI*)(HANDLE, PIO_STATUS_BLOCK, PVOID, ULONG, ULONG);
	RtlGetLastNtStatus_t RtlGetLastNtStatus_;
	NtSetInformationFile_t NtSetInformationFile_;

	unsigned long last_status()
	{
		return RtlGetLastNtStatus_ ? static_cast<unsigned long>(RtlGetLastNtStatus_()) : 0;
	}

	std::uint64_t fnv(std::uint64_t hash, const unsigned char* data, size_t size)
	{
		for (size_t i = 0; i < size; i++) {
			hash ^= data[i];
			hash *= 0x100000001b3ull;
		}
		return hash;
	}

	// reads the whole file through a handle: 'K' right content, 'B' other content, 'R' read error
	char read_check(HANDLE file, const std::wstring& original, std::uint64_t* got = nullptr)
	{
		auto hash = std::uint64_t{ 0xcbf29ce484222325ull };
		static std::vector<unsigned char> buffer(1 << 20);
		std::uint64_t total = 0;
		for (;;) {
			auto read = DWORD{};
			if (!ReadFile(file, buffer.data(), static_cast<DWORD>(buffer.size()), &read, nullptr))
				return 'R';
			if (!read)
				break;
			hash = fnv(hash, buffer.data(), read);
			total += read;
		}
		if (got)
			*got = hash;
		auto expected = manifest.find(lower(original));
		if (expected == manifest.end())
			return '?';
		return expected->second.first == total && expected->second.second == hash ? 'K' : 'B';
	}

	struct Check {
		bool listed = false;   // FindFirstFileW
		DWORD find_attributes = 0;
		std::uint64_t find_size = 0;
		DWORD attributes = INVALID_FILE_ATTRIBUTES;
		DWORD attributes_error = 0;
		char open = '-';        // K B R ? or E (open error)
		DWORD open_error = 0;
		unsigned long open_status = 0;
		char meta = '-';        // FILE_READ_ATTRIBUTES only: O ok, E error
		DWORD meta_error = 0;
	};

	Check check(const std::wstring& path, const std::wstring& original)
	{
		auto result = Check{};
		auto found = WIN32_FIND_DATAW{};
		auto search = FindFirstFileW(path.c_str(), &found);
		if (search != INVALID_HANDLE_VALUE) {
			result.listed = true;
			result.find_attributes = found.dwFileAttributes;
			result.find_size = (std::uint64_t{ found.nFileSizeHigh } << 32) | found.nFileSizeLow;
			FindClose(search);
		}
		SetLastError(0);
		result.attributes = GetFileAttributesW(path.c_str());
		result.attributes_error = result.attributes == INVALID_FILE_ATTRIBUTES ? GetLastError() : 0;

		auto file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, 0, nullptr);
		if (file == INVALID_HANDLE_VALUE) {
			result.open = 'E';
			result.open_error = GetLastError();
			result.open_status = last_status();
		}
		else {
			result.open = read_check(file, original);
			CloseHandle(file);
		}

		file = CreateFileW(path.c_str(), FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
		if (file == INVALID_HANDLE_VALUE) {
			result.meta = 'E';
			result.meta_error = GetLastError();
		}
		else {
			result.meta = 'O';
			CloseHandle(file);
		}
		return result;
	}

	void report(const char* label, const std::wstring& path, const std::wstring& original)
	{
		auto c = check(path, original);
		char open[40];
		if (c.open == 'E')
			std::snprintf(open, sizeof open, "E%lu/%08lX", c.open_error, c.open_status);
		else
			std::snprintf(open, sizeof open, "%c", c.open);
		out(true, "    %-4s L%d %-16s m%c  %ls\n", label, c.listed ? 1 : 0, open, c.meta, path.c_str() + 3);
		out(false, "         find attr=0x%lX size=%llu | GetFileAttributes=0x%lX err=%lu | meta err=%lu\n", c.find_attributes,
			static_cast<unsigned long long>(c.find_size), c.attributes, c.attributes_error, c.meta_error);
	}

	struct Case {
		const char* id;
		const char* what;
		std::vector<std::pair<std::wstring, std::wstring>> names; // path to check, original path (content)
	};
	std::vector<Case> cases;

	unsigned long long free_space()
	{
		auto available = ULARGE_INTEGER{};
		GetDiskFreeSpaceExW(L"X:\\", &available, nullptr, nullptr);
		return available.QuadPart;
	}

	void result(const char* id, const char* what, bool ok, DWORD error, std::vector<std::pair<std::wstring, std::wstring>> names)
	{
		out(true, "%s %-28s op=%s", id, what, ok ? "ok" : "FAIL");
		if (!ok)
			out(true, " err=%lu st=%08lX", error, last_status());
		out(true, "  free=%lluMB\n", free_space() >> 20);
		for (size_t i = 0; i < names.size(); i++)
			report(i == 0 ? "new" : i == 1 ? "old" : "2nd", names[i].first, names[i].second);
		cases.push_back({ id, what, std::move(names) });
	}

	void read_whole(const std::wstring& path)
	{
		auto file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, 0, nullptr);
		if (file == INVALID_HANDLE_VALUE) {
			out(true, "  (warm-up read of %ls failed: %lu)\n", path.c_str(), GetLastError());
			return;
		}
		read_check(file, path);
		CloseHandle(file);
	}

	bool move_file(const std::wstring& from, const std::wstring& to, DWORD flags = 0)
	{
		return MoveFileExW(from.c_str(), to.c_str(), flags);
	}

	// FILE_RENAME_INFORMATION (and its Ex form: Flags in place of ReplaceIfExists)
	bool rename_by_handle(const std::wstring& from, const std::wstring& name, int information_class, ULONG flags, HANDLE directory = nullptr, bool native = false)
	{
		auto file = CreateFileW(from.c_str(), DELETE | SYNCHRONIZE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, 0, nullptr);
		if (file == INVALID_HANDLE_VALUE)
			return false;
		auto size = sizeof(ULONG) * 2 + sizeof(HANDLE) + sizeof(ULONG) + name.size() * sizeof(wchar_t) + 2;
		auto buffer = std::vector<unsigned char>(size + 16);
		auto* p = buffer.data();
		*reinterpret_cast<ULONG*>(p) = flags; // ReplaceIfExists (BOOLEAN) or Flags (ULONG), same offset
		*reinterpret_cast<HANDLE*>(p + 8) = directory;
		*reinterpret_cast<ULONG*>(p + 16) = static_cast<ULONG>(name.size() * sizeof(wchar_t));
		std::memcpy(p + 20, name.c_str(), name.size() * sizeof(wchar_t));
		auto ok = false;
		if (native) {
			auto status = IO_STATUS_BLOCK{};
			auto result = NtSetInformationFile_(file, &status, p, static_cast<ULONG>(size), information_class == 22 ? 65 : 10);
			ok = result >= 0;
			if (!ok)
				SetLastError(static_cast<DWORD>(result));
		}
		else {
			ok = SetFileInformationByHandle(file, static_cast<FILE_INFO_BY_HANDLE_CLASS>(information_class), p, static_cast<DWORD>(size));
		}
		auto error = GetLastError();
		CloseHandle(file);
		SetLastError(error);
		return ok;
	}

	void write_file(const std::wstring& path, size_t size)
	{
		auto file = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
		auto data = std::vector<unsigned char>(size);
		for (size_t i = 0; i < size; i++)
			data[i] = static_cast<unsigned char>(i * 7 + 3);
		auto written = DWORD{};
		WriteFile(file, data.data(), static_cast<DWORD>(size), &written, nullptr);
		CloseHandle(file);
		manifest[lower(path)] = { size, fnv(0xcbf29ce484222325ull, data.data(), size) };
	}

	std::wstring find_windows_drive()
	{
		for (wchar_t letter = L'C'; letter <= L'Z'; letter++) {
			if (letter == L'X')
				continue;
			auto path = std::wstring{ letter } + L":\\Windows\\System32\\config\\SYSTEM";
			if (GetFileAttributesW(path.c_str()) != INVALID_FILE_ATTRIBUTES)
				return std::wstring{ letter } + L":\\";
		}
		return {};
	}

	void run_cases()
	{
		auto t = root + L"t\\";
		auto n = root + L"new\\";
		auto wd = root + L"wd\\";
		CreateDirectoryW(n.c_str(), nullptr);

		auto ok = move_file(t + L"c01.bin", t + L"c01_r.bin");
		result("C01", "ren same dir (cold)", ok, GetLastError(), { { t + L"c01_r.bin", t + L"c01.bin" }, { t + L"c01.bin", t + L"c01.bin" } });

		read_whole(t + L"c02.bin");
		ok = move_file(t + L"c02.bin", t + L"c02_r.bin");
		result("C02", "ren same dir (after read)", ok, GetLastError(), { { t + L"c02_r.bin", t + L"c02.bin" }, { t + L"c02.bin", t + L"c02.bin" } });

		ok = move_file(t + L"c03.bin", n + L"c03.bin");
		result("C03", "move to new dir (cold)", ok, GetLastError(), { { n + L"c03.bin", t + L"c03.bin" }, { t + L"c03.bin", t + L"c03.bin" } });

		ok = move_file(t + L"c04.bin", wd + L"c04.bin");
		result("C04", "move to image dir", ok, GetLastError(), { { wd + L"c04.bin", t + L"c04.bin" }, { t + L"c04.bin", t + L"c04.bin" } });

		ok = move_file(t + L"c05.bin", wd + L"c05.bin", MOVEFILE_REPLACE_EXISTING);
		result("C05", "replace, same content", ok, GetLastError(), { { wd + L"c05.bin", t + L"c05.bin" }, { t + L"c05.bin", t + L"c05.bin" } });

		ok = move_file(t + L"c06.bin", wd + L"c06.bin", MOVEFILE_REPLACE_EXISTING);
		result("C06", "replace, other content", ok, GetLastError(), { { wd + L"c06.bin", t + L"c06.bin" }, { t + L"c06.bin", t + L"c06.bin" } });

		ok = rename_by_handle(t + L"c07.bin", n + L"c07.bin", FileRenameInfo, 0);
		result("C07", "SetFileInfo FileRenameInfo", ok, GetLastError(), { { n + L"c07.bin", t + L"c07.bin" }, { t + L"c07.bin", t + L"c07.bin" } });

		ok = rename_by_handle(t + L"c08.bin", n + L"c08.bin", 22 /* FileRenameInfoEx */, 0x1 | 0x2 /* REPLACE_IF_EXISTS | POSIX_SEMANTICS */);
		result("C08", "FileRenameInfoEx posix", ok, GetLastError(), { { n + L"c08.bin", t + L"c08.bin" }, { t + L"c08.bin", t + L"c08.bin" } });

		{
			auto directory = CreateFileW(n.c_str(), FILE_LIST_DIRECTORY | FILE_ADD_FILE | SYNCHRONIZE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
			ok = directory != INVALID_HANDLE_VALUE && rename_by_handle(t + L"c09.bin", L"c09.bin", 10, 0, directory, true);
			auto error = GetLastError();
			if (directory != INVALID_HANDLE_VALUE)
				CloseHandle(directory);
			result("C09", "NtSetInfo rename rel. root", ok, error, { { n + L"c09.bin", t + L"c09.bin" }, { t + L"c09.bin", t + L"c09.bin" } });
		}

		ok = CreateHardLinkW((n + L"c10.bin").c_str(), (t + L"c10.bin").c_str(), nullptr);
		result("C10", "hard link into new dir", ok, GetLastError(), { { n + L"c10.bin", t + L"c10.bin" }, { t + L"c10.bin", t + L"c10.bin" } });

		ok = CreateHardLinkW((n + L"c11.bin").c_str(), (t + L"c11.bin").c_str(), nullptr);
		if (ok)
			ok = DeleteFileW((t + L"c11.bin").c_str());
		result("C11", "hard link, delete original", ok, GetLastError(), { { n + L"c11.bin", t + L"c11.bin" }, { t + L"c11.bin", t + L"c11.bin" } });

		ok = CreateHardLinkW((t + L"c12_l.bin").c_str(), (t + L"c12.bin").c_str(), nullptr);
		result("C12", "hard link same dir", ok, GetLastError(), { { t + L"c12_l.bin", t + L"c12.bin" }, { t + L"c12.bin", t + L"c12.bin" } });

		{
			auto file = CreateFileW((t + L"c13.bin").c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, 0, nullptr);
			ok = move_file(t + L"c13.bin", n + L"c13.bin");
			auto error = GetLastError();
			if (file != INVALID_HANDLE_VALUE) {
				auto got = std::uint64_t{};
				auto read = read_check(file, t + L"c13.bin", &got);
				out(true, "C13 read through handle opened before the move: %c\n", read);
				CloseHandle(file);
			}
			result("C13", "move while open", ok, error, { { n + L"c13.bin", t + L"c13.bin" }, { t + L"c13.bin", t + L"c13.bin" } });
		}

		{
			auto id = BY_HANDLE_FILE_INFORMATION{};
			auto file = CreateFileW((t + L"c14.bin").c_str(), FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, 0, nullptr);
			GetFileInformationByHandle(file, &id);
			CloseHandle(file);
			auto file_id = (std::uint64_t{ id.nFileIndexHigh } << 32) | id.nFileIndexLow;
			out(true, "C14 file id before the move: %016llX links=%lu vol=%08lX\n", static_cast<unsigned long long>(file_id), id.nNumberOfLinks, id.dwVolumeSerialNumber);
			ok = move_file(t + L"c14.bin", n + L"c14.bin");
			auto error = GetLastError();
			auto volume = CreateFileW(L"X:\\", FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
			auto descriptor = FILE_ID_DESCRIPTOR{};
			descriptor.dwSize = sizeof descriptor;
			descriptor.Type = FileIdType;
			descriptor.FileId.QuadPart = static_cast<LONGLONG>(file_id);
			auto byid = OpenFileById(volume, &descriptor, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, 0);
			if (byid == INVALID_HANDLE_VALUE)
				out(true, "C14 OpenFileById: error %lu st=%08lX\n", GetLastError(), last_status());
			else {
				out(true, "C14 OpenFileById: read %c\n", read_check(byid, t + L"c14.bin"));
				CloseHandle(byid);
			}
			CloseHandle(volume);
			result("C14", "move, then open by id", ok, error, { { n + L"c14.bin", t + L"c14.bin" }, { t + L"c14.bin", t + L"c14.bin" } });
		}

		ok = SetFileAttributesW((t + L"c15.bin").c_str(), FILE_ATTRIBUTE_ARCHIVE) && move_file(t + L"c15.bin", n + L"c15.bin");
		result("C15", "attr ARCHIVE, then move", ok, GetLastError(), { { n + L"c15.bin", t + L"c15.bin" }, { t + L"c15.bin", t + L"c15.bin" } });

		{
			auto before = free_space();
			auto file = CreateFileW((t + L"c16.bin").c_str(), GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
			auto opened = file != INVALID_HANDLE_VALUE;
			if (opened)
				CloseHandle(file);
			out(true, "C16 opened for write: %d, free space change %lld KB\n", opened, (static_cast<long long>(free_space()) - static_cast<long long>(before)) / 1024);
			ok = move_file(t + L"c16.bin", n + L"c16.bin");
			result("C16", "open for write, then move", ok, GetLastError(), { { n + L"c16.bin", t + L"c16.bin" }, { t + L"c16.bin", t + L"c16.bin" } });
		}

		ok = move_file(t + L"c17.bin", n + L"c17.bin");
		if (ok)
			ok = move_file(n + L"c17.bin", t + L"c17.bin");
		result("C17", "move and back", ok, GetLastError(), { { t + L"c17.bin", t + L"c17.bin" }, { n + L"c17.bin", t + L"c17.bin" } });

		ok = move_file(t + L"c18.bin", n + L"c18.bin");
		result("C18", "8 MB file to new dir", ok, GetLastError(), { { n + L"c18.bin", t + L"c18.bin" }, { t + L"c18.bin", t + L"c18.bin" } });

		ok = move_file(sys32 + sys32_prefix + L"c19.bin", n + L"c19.bin");
		result("C19", "System32 file to new dir", ok, GetLastError(), { { n + L"c19.bin", sys32 + sys32_prefix + L"c19.bin" }, { sys32 + sys32_prefix + L"c19.bin", sys32 + sys32_prefix + L"c19.bin" } });

		ok = CreateHardLinkW((n + L"c20.bin").c_str(), (sys32 + sys32_prefix + L"c20.bin").c_str(), nullptr);
		if (ok) {
			auto copied = CopyFileW((n + L"c20.bin").c_str(), (n + L"c20_copy.bin").c_str(), FALSE);
			out(true, "C20 CopyFileW from the link: %d (err %lu)\n", copied, copied ? 0ul : GetLastError());
			manifest[lower(n + L"c20_copy.bin")] = manifest[lower(sys32 + sys32_prefix + L"c20.bin")];
		}
		result("C20", "hard link from System32", ok, GetLastError(), { { n + L"c20.bin", sys32 + sys32_prefix + L"c20.bin" }, { sys32 + sys32_prefix + L"c20.bin", sys32 + sys32_prefix + L"c20.bin" }, { n + L"c20_copy.bin", sys32 + sys32_prefix + L"c20.bin" } });

		ok = CreateSymbolicLinkW((n + L"c21.bin").c_str(), (sys32 + sys32_prefix + L"c21.bin").c_str(), 0);
		if (ok) {
			auto copied = CopyFileW((n + L"c21.bin").c_str(), (n + L"c21_copy.bin").c_str(), FALSE);
			out(true, "C21 CopyFileW from the symlink: %d (err %lu)\n", copied, copied ? 0ul : GetLastError());
		}
		result("C21", "symlink to System32 file", ok, GetLastError(), { { n + L"c21.bin", sys32 + sys32_prefix + L"c21.bin" }, { sys32 + sys32_prefix + L"c21.bin", sys32 + sys32_prefix + L"c21.bin" }, { n + L"c21_copy.bin", sys32 + sys32_prefix + L"c21.bin" } });

		ok = move_file(root + L"dsrc", root + L"ddst");
		result("C22", "rename image directory", ok, GetLastError(), { { root + L"ddst\\f.bin", root + L"dsrc\\f.bin" }, { root + L"dsrc\\f.bin", root + L"dsrc\\f.bin" } });

		write_file(n + L"c23.bin", 65536);
		ok = move_file(n + L"c23.bin", n + L"c23_r.bin");
		manifest[lower(n + L"c23_r.bin")] = manifest[lower(n + L"c23.bin")];
		result("C23", "control: file made in PE", ok, GetLastError(), { { n + L"c23_r.bin", n + L"c23_r.bin" }, { n + L"c23.bin", n + L"c23.bin" } });

		ok = ReplaceFileW((wd + L"c24.bin").c_str(), (t + L"c24.bin").c_str(), nullptr, 0, nullptr, nullptr);
		result("C24", "ReplaceFileW", ok, GetLastError(), { { wd + L"c24.bin", t + L"c24.bin" }, { t + L"c24.bin", t + L"c24.bin" } });

		ok = CopyFileW((t + L"c25.bin").c_str(), (n + L"c25.bin").c_str(), FALSE);
		result("C25", "control: CopyFileW", ok, GetLastError(), { { n + L"c25.bin", t + L"c25.bin" }, { t + L"c25.bin", t + L"c25.bin" } });

		ok = move_file(t + L"c26.bin", t + L"c26_r.bin");
		result("C26", "ren same dir, 100 bytes", ok, GetLastError(), { { t + L"c26_r.bin", t + L"c26.bin" }, { t + L"c26.bin", t + L"c26.bin" } });

		read_whole(t + L"c27.bin");
		ok = move_file(t + L"c27.bin", n + L"c27.bin");
		result("C27", "move to new dir (after read)", ok, GetLastError(), { { n + L"c27.bin", t + L"c27.bin" }, { t + L"c27.bin", t + L"c27.bin" } });

		{
			auto data = WIN32_FILE_ATTRIBUTE_DATA{};
			GetFileAttributesExW((sys32 + sys32_prefix + L"c28.bin").c_str(), GetFileExInfoStandard, &data);
			ok = move_file(sys32 + sys32_prefix + L"c28.bin", n + L"c28.bin");
			result("C28", "System32 to new dir (attr q)", ok, GetLastError(), { { n + L"c28.bin", sys32 + sys32_prefix + L"c28.bin" }, { sys32 + sys32_prefix + L"c28.bin", sys32 + sys32_prefix + L"c28.bin" } });
		}

		ok = move_file(t + L"c29.bin", wd + L"c29_r.bin");
		result("C29", "move to image dir, new name", ok, GetLastError(), { { wd + L"c29_r.bin", t + L"c29.bin" }, { t + L"c29.bin", t + L"c29.bin" } });

		// a second link name of a file that was just linked: are both names served from the image?
		ok = CreateHardLinkW((n + L"c30.bin").c_str(), (sys32 + sys32_prefix + L"c30.bin").c_str(), nullptr);
		if (ok)
			read_whole(sys32 + sys32_prefix + L"c30.bin");
		result("C30", "hard link, then read orig", ok, GetLastError(), { { n + L"c30.bin", sys32 + sys32_prefix + L"c30.bin" }, { sys32 + sys32_prefix + L"c30.bin", sys32 + sys32_prefix + L"c30.bin" } });

		// compressible content (stored compressed in the image; the cases above are random data, stored as is)
		ok = move_file(t + L"c31.bin", n + L"c31.bin");
		result("C31", "compressible, to new dir", ok, GetLastError(), { { n + L"c31.bin", t + L"c31.bin" }, { t + L"c31.bin", t + L"c31.bin" } });

		ok = move_file(t + L"c32.bin", t + L"c32_r.bin");
		result("C32", "compressible, ren same dir", ok, GetLastError(), { { t + L"c32_r.bin", t + L"c32.bin" }, { t + L"c32.bin", t + L"c32.bin" } });
	}

	void recheck(const char* when)
	{
		out(true, "=== %s, free %llu MB\n", when, free_space() >> 20);
		for (const auto& item : cases) {
			out(true, "%s %s\n", item.id, item.what);
			for (size_t i = 0; i < item.names.size(); i++)
				report(i == 0 ? "new" : i == 1 ? "old" : "2nd", item.names[i].first, item.names[i].second);
		}
	}
}

int wmain(int count, wchar_t** arguments)
{
	auto* ntdll = GetModuleHandleW(L"ntdll.dll");
	RtlGetLastNtStatus_ = reinterpret_cast<RtlGetLastNtStatus_t>(reinterpret_cast<void*>(GetProcAddress(ntdll, "RtlGetLastNtStatus")));
	NtSetInformationFile_ = reinterpret_cast<NtSetInformationFile_t>(reinterpret_cast<void*>(GetProcAddress(ntdll, "NtSetInformationFile")));

	auto tag = std::wstring{ count > 1 ? arguments[1] : L"run" };
	auto set = std::wstring{ count > 2 ? arguments[2] : L"s1" };
	root += set + L"\\";
	sys32_prefix += set + L"_";
	auto log = std::wstring{};
	auto now = SYSTEMTIME{};
	GetLocalTime(&now);
	wchar_t stamp[16];
	swprintf(stamp, 16, L"%02u%02u%02u", now.wHour, now.wMinute, now.wSecond);
	if (count > 3)
		log = arguments[3];
	else if (auto drive = find_windows_drive(); !drive.empty()) {
		CreateDirectoryW((drive + L"a2probe").c_str(), nullptr);
		log = drive + L"a2probe\\" + tag + L"-" + set + L"-" + stamp + L".log";
	}
	if (!log.empty())
		logfile = _wfopen(log.c_str(), L"w");

	out(true, "renprobe %ls set %ls at %ls (%llu s after boot), log %ls\n", tag.c_str(), set.c_str(), stamp, static_cast<unsigned long long>(GetTickCount64() / 1000), logfile ? log.c_str() : L"(none)");
	wchar_t name[MAX_PATH]{}, fs[MAX_PATH]{};
	auto serial = DWORD{}, length = DWORD{}, flags = DWORD{};
	GetVolumeInformationW(L"X:\\", name, MAX_PATH, &serial, &length, &flags, fs, MAX_PATH);
	out(true, "X: fs=%ls flags=0x%08lX (hard links %d, reparse %d) free=%llu MB\n", fs, flags, (flags & FILE_SUPPORTS_HARD_LINKS) != 0,
		(flags & FILE_SUPPORTS_REPARSE_POINTS) != 0, free_space() >> 20);
	out(true, "legend: L listed (FindFirstFile)  K read ok  B other content  R read error  E<win32>/<ntstatus> open error  m meta-open O/E\n");

	load_manifest();
	out(true, "manifest: %zu files\n", manifest.size());
	run_cases();
	Sleep(15000);
	recheck("15 s later");
	if (logfile)
		std::fclose(logfile);
	return 0;
}
