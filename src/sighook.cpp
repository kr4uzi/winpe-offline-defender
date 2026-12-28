// sighook.dll - adjusts Microsoft's offline scanner (OfflineScannerShell.exe) through three import hooks in its main
// module. defender-offline.exe loads it into the scanner before the scanner's first instruction runs.
//
// 1. Our definitions (SetEnvironmentVariableW)
//    The scanner's signature search accepts only a *file* named mpam-fex64.exe and stores its path in
//    %MpOffline_SigPackagePath%. The copy step after it (XCopySignatures) reads the same variable but needs a
//    *folder*, and fails with 0x800700b7 for the file. We hand it the folder in %SIGHOOK_DIR% instead, which holds
//    the unpacked package (mpengine.dll and the *.vdm files).
//
// 2. Only the definition files (CopyFileW)
//    The copy step copies every file of that folder onto the scanned drive (one folder, no subfolders). When the
//    definitions come through wimboot, the folder is X:\Windows\System32: the hook skips every file there that is
//    not mpengine.dll or a .vdm file and reports it as copied. That way the definitions are used where wimboot put
//    them: copying or moving them into a folder of their own would cost RAM disk space, and renaming files of the
//    boot image is broken in Windows PE (fbwf.sys stores an uninitialized "original path" for a renamed file).
//
// 3. Full scan (mpclient!MpScanStart)
//    The scanner always starts a quick scan (MPSCAN_TYPE_QUICK = 1). With %SIGHOOK_SCANTYPE%=full it starts a full
//    one (MPSCAN_TYPE_FULL = 2).
//
// Every other call passes through unchanged. %SIGHOOK_LOG% names a log file.
#include <windows.h>

#include <cstring>
#include <cwchar>
#include <format>
#include <string>
#include <string_view>

namespace {
	constexpr auto scan_type_quick = DWORD{ 1 };
	constexpr auto scan_type_full = DWORD{ 2 };

	using SetEnvironmentVariableW_t = BOOL(WINAPI*)(LPCWSTR, LPCWSTR);
	using CopyFileW_t = BOOL(WINAPI*)(LPCWSTR, LPCWSTR, BOOL);
	using MpScanStart_t = HRESULT(WINAPI*)(HANDLE, DWORD, DWORD, void*, void*, HANDLE*);

	SetEnvironmentVariableW_t real_SetEnvironmentVariableW;
	CopyFileW_t real_CopyFileW;
	MpScanStart_t real_MpScanStart;

	constexpr const wchar_t* definition_files[] = { L"mpengine.dll", L"mpasbase.vdm", L"mpasdlta.vdm", L"mpavbase.vdm", L"mpavdlta.vdm" };
	unsigned long skipped_copies = 0;

	std::wstring environment(const wchar_t* name)
	{
		wchar_t buffer[MAX_PATH]{};
		auto length = GetEnvironmentVariableW(name, buffer, MAX_PATH);
		return length && length < MAX_PATH ? std::wstring{ buffer, length } : std::wstring{};
	}

	void log(const std::wstring_view& line)
	{
		auto text = L"sighook: " + std::wstring{ line } + L"\r\n";
		OutputDebugStringW(text.c_str());

		auto path = environment(L"SIGHOOK_LOG");
		if (path.empty())
			return;

		auto file = CreateFileW(path.c_str(), FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
		if (file == INVALID_HANDLE_VALUE)
			return;

		auto size = WideCharToMultiByte(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), nullptr, 0, nullptr, nullptr);
		auto utf8 = std::string(size, '\0');
		WideCharToMultiByte(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), utf8.data(), size, nullptr, nullptr);
		auto written = DWORD{ 0 };
		WriteFile(file, utf8.data(), static_cast<DWORD>(utf8.size()), &written, nullptr);
		CloseHandle(file);
	}

	bool is_directory(const std::wstring& path)
	{
		auto attributes = GetFileAttributesW(path.c_str());
		return attributes != INVALID_FILE_ATTRIBUTES && (attributes & FILE_ATTRIBUTE_DIRECTORY);
	}

	BOOL WINAPI hook_SetEnvironmentVariableW(LPCWSTR name, LPCWSTR value)
	{
		if (name && value && _wcsicmp(name, L"MpOffline_SigPackagePath") == 0 && !is_directory(value)
			&& GetFileAttributesW(value) != INVALID_FILE_ATTRIBUTES) {
			auto folder = environment(L"SIGHOOK_DIR");
			if (!folder.empty() && is_directory(folder)) {
				log(std::format(L"MpOffline_SigPackagePath {} -> {}", value, folder));
				return real_SetEnvironmentVariableW(name, folder.c_str());
			}

			log(std::format(L"no definitions folder in SIGHOOK_DIR, keeping {}", value));
		}

		return real_SetEnvironmentVariableW(name, value);
	}

	// the folder part of a path, without the trailing backslash
	std::wstring_view folder_of(std::wstring_view path)
	{
		auto end = path.find_last_of(L"\\/");
		return end == std::wstring_view::npos ? std::wstring_view{} : path.substr(0, end);
	}

	bool same_folder(std::wstring_view a, std::wstring b)
	{
		while (!b.empty() && (b.back() == L'\\' || b.back() == L'/'))
			b.pop_back();
		return a.size() == b.size() && CompareStringOrdinal(a.data(), static_cast<int>(a.size()), b.data(), static_cast<int>(b.size()), TRUE) == CSTR_EQUAL;
	}

	BOOL WINAPI hook_CopyFileW(LPCWSTR source, LPCWSTR target, BOOL failIfExists)
	{
		auto folder = environment(L"SIGHOOK_DIR");
		if (source && !folder.empty() && same_folder(folder_of(source), folder)) {
			auto name = std::wstring_view{ source }.substr(folder_of(source).size() + 1);
			auto wanted = false;
			for (const auto* file : definition_files)
				wanted = wanted || CompareStringOrdinal(name.data(), static_cast<int>(name.size()), file, -1, TRUE) == CSTR_EQUAL;
			if (!wanted) {
				++skipped_copies;
				return TRUE;
			}

			auto result = real_CopyFileW(source, target, failIfExists);
			auto error = GetLastError();
			log(std::format(L"CopyFileW {} -> {}: {} ({} other files of the folder skipped so far)", source, target, result ? L"copied" : std::format(L"error {}", error), skipped_copies));
			SetLastError(error);
			return result;
		}

		return real_CopyFileW(source, target, failIfExists);
	}

	HRESULT WINAPI hook_MpScanStart(HANDLE manager, DWORD type, DWORD options, void* resources, void* callback, HANDLE* scan)
	{
		if (type == scan_type_quick && _wcsicmp(environment(L"SIGHOOK_SCANTYPE").c_str(), L"full") == 0) {
			log(L"MpScanStart: quick -> full scan");
			type = scan_type_full;
		}

		return real_MpScanStart(manager, type, options, resources, callback, scan);
	}

	// points the main module's imports of `function` (from any DLL, or only from `library`) at `hook` and returns the
	// original. SetEnvironmentVariableW comes through an API set (api-ms-win-core-processenvironment-...), not kernel32
	void* patch_import(const char* library, const char* function, void* hook)
	{
		auto base = reinterpret_cast<BYTE*>(GetModuleHandleW(nullptr));
		auto dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
		auto nt = reinterpret_cast<const IMAGE_NT_HEADERS*>(base + dos->e_lfanew);
		auto directory = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
		if (!directory.VirtualAddress)
			return nullptr;

		auto original = static_cast<void*>(nullptr);
		for (auto import = reinterpret_cast<const IMAGE_IMPORT_DESCRIPTOR*>(base + directory.VirtualAddress); import->Name; import++) {
			if (!import->OriginalFirstThunk || (library && _stricmp(reinterpret_cast<const char*>(base + import->Name), library) != 0))
				continue;

			auto names = reinterpret_cast<const IMAGE_THUNK_DATA*>(base + import->OriginalFirstThunk);
			auto addresses = reinterpret_cast<IMAGE_THUNK_DATA*>(base + import->FirstThunk);
			for (; names->u1.AddressOfData; names++, addresses++) {
				if (IMAGE_SNAP_BY_ORDINAL(names->u1.Ordinal))
					continue;

				auto byName = reinterpret_cast<const IMAGE_IMPORT_BY_NAME*>(base + names->u1.AddressOfData);
				if (std::strcmp(reinterpret_cast<const char*>(byName->Name), function) != 0)
					continue;

				auto protection = DWORD{};
				if (!VirtualProtect(&addresses->u1.Function, sizeof(addresses->u1.Function), PAGE_READWRITE, &protection))
					continue;

				if (!original)
					original = reinterpret_cast<void*>(addresses->u1.Function);
				addresses->u1.Function = reinterpret_cast<ULONG_PTR>(hook);
				VirtualProtect(&addresses->u1.Function, sizeof(addresses->u1.Function), protection, &protection);
			}
		}

		return original;
	}

	template<typename Function>
	void install(const char* library, const char* function, Function hook, Function& real)
	{
		real = reinterpret_cast<Function>(patch_import(library, function, reinterpret_cast<void*>(hook)));
		auto name = std::wstring{ function, function + std::strlen(function) };
		log(real ? L"hooked " + name : L"no import of " + name);
	}
}

BOOL WINAPI DllMain(HINSTANCE instance, DWORD reason, LPVOID)
{
	if (reason == DLL_PROCESS_ATTACH) {
		DisableThreadLibraryCalls(instance);
		install(nullptr, "SetEnvironmentVariableW", &hook_SetEnvironmentVariableW, real_SetEnvironmentVariableW);
		install(nullptr, "CopyFileW", &hook_CopyFileW, real_CopyFileW);
		install("mpclient.dll", "MpScanStart", &hook_MpScanStart, real_MpScanStart);
	}

	return TRUE;
}
