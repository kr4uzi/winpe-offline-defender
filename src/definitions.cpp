#include "log.h"
#include "machine.h"
#include "paths.h"
#include "win32.h"

#include <algorithm>
#include <array>
#include <format>
#include <vector>

using namespace defender_offline;

namespace {
	// what mpam-fex64.exe / mpam-fe.exe (a cabinet) unpacks to. MpSigStub.exe, the installer, is not needed
	constexpr auto definition_files = std::array{ L"mpengine.dll", L"mpasbase.vdm", L"mpasdlta.vdm", L"mpavbase.vdm", L"mpavdlta.vdm" };

	bool complete(const std::filesystem::path& folder)
	{
		auto error = std::error_code{};
		return std::ranges::all_of(definition_files, [&](const auto* name) { return std::filesystem::is_regular_file(folder / name, error); });
	}

	// the delta files carry the version of the whole set
	void read_version(const std::filesystem::path& folder, DefinitionSet& set)
	{
		for (const auto* name : { L"mpavdlta.vdm", L"mpasdlta.vdm", L"mpavbase.vdm" }) {
			auto path = folder / name;
			auto handle = DWORD{};
			auto size = GetFileVersionInfoSizeW(path.c_str(), &handle);
			auto data = std::vector<std::byte>(size);
			auto* info = static_cast<VS_FIXEDFILEINFO*>(nullptr);
			auto length = UINT{};
			if (!size || !GetFileVersionInfoW(path.c_str(), 0, size, data.data()) || !VerQueryValueW(data.data(), L"\\", reinterpret_cast<void**>(&info), &length) || length < sizeof(*info))
				continue;

			set.version = std::format(L"{}.{}.{}.{}", HIWORD(info->dwFileVersionMS), LOWORD(info->dwFileVersionMS), HIWORD(info->dwFileVersionLS), LOWORD(info->dwFileVersionLS));

			// files that came through wimboot may carry no useful time
			auto attributes = WIN32_FILE_ATTRIBUTE_DATA{};
			auto time = SYSTEMTIME{};
			if (GetFileAttributesExW(path.c_str(), GetFileExInfoStandard, &attributes) && FileTimeToSystemTime(&attributes.ftLastWriteTime, &time) && time.wYear >= 2010)
				set.date = std::format(L"{:04}-{:02}-{:02}", time.wYear, time.wMonth, time.wDay);
			return;
		}
	}
}

task<std::optional<DefinitionSet>> Definitions::Prepare()
{
	co_return co_await m_Worker.Run([]() -> std::optional<DefinitionSet> {
		// the PXE server's definitions are the ones kept up to date: they win over those built into the image.
		// wimboot puts them into X:\Windows\System32, and the scanner takes them from there: the hook lets it copy
		// only the definition files of that folder. they are not copied or moved into a folder of their own: that
		// would cost about 240 MB of the RAM disk, and renaming a file of the boot image is broken in Windows PE
		// (fbwf.sys stores an uninitialized "original path" for it; the file then opens as another file, or not at all)
		auto set = DefinitionSet{};
		auto error = std::error_code{};
		set.package_directory = definitions_directory();
		set.unpacked_directory = system_directory();
		if (complete(set.unpacked_directory))
			log(L"definitions in System32 (wimboot)");
		else {
			if (std::ranges::any_of(definition_files, [&](const auto* name) { return std::filesystem::exists(set.unpacked_directory / name, error); }))
				log(L"incomplete definitions in System32 (wimboot), ignored: mpengine.dll and all four .vdm files are needed");
			set.unpacked_directory = unpacked_definitions_directory();
		}
		if (!complete(set.unpacked_directory)) {
			log(L"no definitions: the scanner uses those of the scanned Windows");
			return std::nullopt;
		}

		// the scanner only accepts a definitions package by its file name; the hook swaps in the folder
		auto placeholder = set.package_directory / definitions_package_name;
		if (!std::filesystem::exists(placeholder)) {
			std::filesystem::create_directories(set.package_directory);
			auto file = Handle{ CreateFileW(placeholder.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr) };
			if (file.get() == INVALID_HANDLE_VALUE) {
				file.release();
				throw last_error(L"Create " + placeholder.wstring());
			}
		}

		read_version(set.unpacked_directory, set);
		log(std::format(L"definitions {} ({})", set.version, set.date));
		return set;
	});
}
