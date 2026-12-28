// fsprobe.exe - a test for Windows PE, not part of the image: shows how the file system checks the application
// relies on behave there, for the paths the application builds and for a file created and moved while it runs.
//
//   fsprobe                 checks the application's paths and a file it creates and moves in %TEMP%
//   fsprobe PATH...         checks these paths instead
//   fsprobe --prepare       also runs the application's real Definitions::Prepare (it moves definitions out of
//                           System32 the way it does when wimboot put them there)
//
// put it next to defender-offline.exe (X:\DefenderOffline): application_directory() is its own folder
#include "machine.h"
#include "paths.h"
#include "win32.h"
#include "worker.h"

#include <cerrno>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <string>
#include <vector>
#include <sys/stat.h>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/use_future.hpp>

using namespace defender_offline;

namespace {
#if defined(_MSC_VER)
	constexpr auto library = "MSVC STL";
#elif defined(__GLIBCXX__)
	constexpr auto library = "libstdc++";
#else
	constexpr auto library = "other";
#endif

	const char* type_name(std::filesystem::file_type type)
	{
		switch (type) {
		case std::filesystem::file_type::none: return "none";
		case std::filesystem::file_type::not_found: return "not_found";
		case std::filesystem::file_type::regular: return "regular";
		case std::filesystem::file_type::directory: return "directory";
		case std::filesystem::file_type::symlink: return "symlink";
		case std::filesystem::file_type::unknown: return "unknown";
		default: return "other";
		}
	}

	// how many checks said "no" for a path that exists
	int failures = 0;

	void check(const std::filesystem::path& path, bool expected = true)
	{
		std::printf("%ls\n", path.c_str());

		auto error = std::error_code{};
		auto status = std::filesystem::status(path, error);
		auto exists = std::filesystem::exists(status);
		std::printf("  std::filesystem::status    %-10s error %d %s\n", type_name(status.type()), error.value(), error ? error.message().c_str() : "");

		SetLastError(0);
		auto attributes = GetFileAttributesW(path.c_str());
		auto attributesError = GetLastError();
		std::printf("  GetFileAttributesW         0x%08lX  error %lu\n", attributes, attributes == INVALID_FILE_ATTRIBUTES ? attributesError : 0ul);

		struct _stat64 info{};
		errno = 0;
		auto stat = _wstat64(path.c_str(), &info);
		std::printf("  _wstat64                   %d  errno %d %s\n", stat, stat ? errno : 0, stat ? std::strerror(errno) : "");

		auto found = WIN32_FIND_DATAW{};
		auto search = FindFirstFileW(path.c_str(), &found);
		auto findError = GetLastError();
		std::printf("  FindFirstFileW             %s  error %lu\n", search != INVALID_HANDLE_VALUE ? "found" : "-", search != INVALID_HANDLE_VALUE ? 0ul : findError);
		if (search != INVALID_HANDLE_VALUE)
			FindClose(search);

		if (expected && search != INVALID_HANDLE_VALUE) {
			failures += !exists;
			failures += attributes == INVALID_FILE_ATTRIBUTES;
			failures += stat != 0;
		}
	}

	// a file created and then moved while the program runs, as Definitions::Prepare does with wimboot's files
	void check_runtime_file()
	{
		auto folder = temp_directory() / L"fsprobe";
		CreateDirectoryW(folder.c_str(), nullptr);
		auto created = folder / L"created.txt";
		auto moved = folder / L"moved.txt";
		DeleteFileW(moved.c_str());

		auto file = CreateFileW(created.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
		if (file == INVALID_HANDLE_VALUE) {
			std::printf("cannot create %ls: error %lu\n", created.c_str(), GetLastError());
			return;
		}
		auto written = DWORD{};
		WriteFile(file, "probe", 5, &written, nullptr);
		CloseHandle(file);
		check(created);

		if (!MoveFileExW(created.c_str(), moved.c_str(), MOVEFILE_REPLACE_EXISTING))
			std::printf("MoveFileExW failed: error %lu\n", GetLastError());
		check(moved);
		check(created, false);
	}

	void run_prepare()
	{
		auto context = boost::asio::io_context{};
		auto worker = Worker{};
		auto definitions = Definitions{ worker };
		auto result = boost::asio::co_spawn(context, definitions.Prepare(), boost::asio::use_future);
		context.run();
		try {
			auto set = result.get();
			if (set)
				std::printf("Definitions::Prepare: %ls (%ls) in %ls\n", set->version.c_str(), set->date.c_str(), set->unpacked_directory.c_str());
			else
				std::printf("Definitions::Prepare: none\n");
		}
		catch (const std::exception& e) {
			std::printf("Definitions::Prepare failed: %s\n", e.what());
		}
		std::printf("(its log: %ls)\n", log_file().c_str());
	}
}

int wmain(int count, wchar_t** arguments)
{
	std::printf("fsprobe, %s, %zu-bit\n", library, sizeof(void*) * 8);
	auto prepare = false;
	auto paths = std::vector<std::filesystem::path>{};
	for (auto index = 1; index < count; index++) {
		if (std::wstring{ arguments[index] } == L"--prepare")
			prepare = true;
		else
			paths.emplace_back(arguments[index]);
	}

	std::printf("application_directory() = %ls\nsystem_directory() = %ls\n\n", application_directory().c_str(), system_directory().c_str());
	if (prepare)
		run_prepare();

	if (paths.empty()) {
		check(application_directory() / L"sighook.dll");
		for (const auto* name : { L"mpengine.dll", L"mpavdlta.vdm" }) {
			check(unpacked_definitions_directory() / name, false);
			check(system_directory() / name, false);
		}
		check(log_file());
		check_runtime_file();
	}
	for (const auto& path : paths)
		check(path);

	std::printf("\n%d check(s) said a file that FindFirstFileW finds does not exist\n", failures);
	return failures ? 1 : 0;
}
