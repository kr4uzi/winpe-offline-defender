#include "log.h"
#include "paths.h"
#include "win32.h"

#include <format>

using namespace defender_offline;

void defender_offline::log(const std::wstring_view& line)
{
	try {
		auto now = SYSTEMTIME{};
		GetLocalTime(&now);
		auto text = std::format(L"{:02}:{:02}:{:02} {}\r\n", now.wHour, now.wMinute, now.wSecond, line);

		auto size = WideCharToMultiByte(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), nullptr, 0, nullptr, nullptr);
		auto utf8 = std::string(size, '\0');
		WideCharToMultiByte(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), utf8.data(), size, nullptr, nullptr);

		auto path = log_file();
		std::filesystem::create_directories(path.parent_path());
		auto file = Handle{ CreateFileW(path.c_str(), FILE_APPEND_DATA, FILE_SHARE_READ, nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr) };
		if (file.get() == INVALID_HANDLE_VALUE) {
			file.release();
			return;
		}

		auto written = DWORD{ 0 };
		WriteFile(file.get(), utf8.data(), static_cast<DWORD>(utf8.size()), &written, nullptr);
	}
	catch (...) {
	}
}

void defender_offline::save_logs(const std::wstring& drive)
{
	try {
		auto folder = scanner_log_folder(drive);
		std::filesystem::create_directories(folder);
		for (const auto& path : { log_file(), hook_log_file() }) {
			if (!std::filesystem::exists(path))
				continue;

			auto copy = folder / path.filename();
			std::filesystem::copy_file(path, copy, std::filesystem::copy_options::overwrite_existing);
			// on the disk now: someone may switch the PC off instead of waiting for the restart
			auto file = Handle{ CreateFileW(copy.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr) };
			if (file.get() != INVALID_HANDLE_VALUE)
				FlushFileBuffers(file.get());
			else
				file.release();
		}
	}
	catch (...) {
	}
}
