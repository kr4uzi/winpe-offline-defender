#include "win32.h"

#include <format>

using namespace defender_offline;

Error defender_offline::system_error(const std::wstring_view& operation, std::uint32_t code)
{
	wchar_t buffer[2048]{};
	FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, nullptr, code, 0, buffer, static_cast<DWORD>(std::size(buffer)), nullptr);

	// system messages end with a line break
	auto description = std::wstring_view{ buffer };
	while (!description.empty() && (description.back() == L'\r' || description.back() == L'\n' || description.back() == L' '))
		description.remove_suffix(1);

	return Error{ std::format(L"{}: {} (0x{:08X})", operation, description, code) };
}

Error defender_offline::last_error(const std::wstring_view& operation)
{
	return system_error(operation, GetLastError());
}

std::filesystem::path defender_offline::application_directory()
{
	wchar_t buffer[MAX_PATH]{};
	auto length = GetModuleFileNameW(nullptr, buffer, static_cast<DWORD>(std::size(buffer)));
	if (!length || length >= std::size(buffer))
		throw last_error(L"Locate defender-offline.exe");

	return std::filesystem::path{ buffer }.parent_path();
}

std::filesystem::path defender_offline::system_directory()
{
	wchar_t buffer[MAX_PATH]{};
	auto length = GetSystemDirectoryW(buffer, static_cast<UINT>(std::size(buffer)));
	if (!length || length >= std::size(buffer))
		throw last_error(L"Locate System32");

	return buffer;
}

