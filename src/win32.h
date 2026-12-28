#pragma once

// only for the .cpp files which talk to Windows: everything else stays free of <windows.h>
#include "error.h"

#include <cstdint>
#include <filesystem>
#include <memory>
#include <string_view>
#include <windows.h>

namespace defender_offline {
	// "Open \\.\C:: Access is denied. (0x00000005)"
	Error system_error(const std::wstring_view& operation, std::uint32_t code);
	Error last_error(const std::wstring_view& operation);

	struct HandleCloser
	{
		void operator()(HANDLE handle) const noexcept { CloseHandle(handle); }
	};
	using Handle = std::unique_ptr<void, HandleCloser>;

	// the folder of defender-offline.exe: the scanner, sighook.dll and the definitions are found relative to it
	std::filesystem::path application_directory();
	// X:\Windows\System32 in Windows PE
	std::filesystem::path system_directory();
}
