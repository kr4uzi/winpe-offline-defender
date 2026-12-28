#include "log.h"
#include "machine.h"
#include "paths.h"
#include "subprocess.h"
#include "win32.h"

#include <format>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/asio/windows/object_handle.hpp>

using namespace defender_offline;

namespace {
	// OfflineScannerShell.exe, started suspended, with sighook.dll loaded before its first instruction runs
	Handle start_with_hook(const std::filesystem::path& executable, const std::vector<std::wstring>& arguments)
	{
		auto hook = application_directory() / L"sighook.dll";
		if (!std::filesystem::exists(hook))
			throw Error{ L"sighook.dll is missing next to defender-offline.exe." };

		auto startup = STARTUPINFOW{};
		startup.cb = sizeof(startup);
		auto process = PROCESS_INFORMATION{};
		auto commandLine = command_line(executable, arguments);
		if (!CreateProcessW(executable.c_str(), commandLine.data(), nullptr, nullptr, FALSE, CREATE_SUSPENDED, nullptr, nullptr, &startup, &process))
			throw last_error(L"Start " + executable.filename().wstring());

		auto owned = Handle{ process.hProcess };
		auto thread = Handle{ process.hThread };
		auto fail = [&](const std::wstring_view& operation) {
			auto error = last_error(operation);
			TerminateProcess(process.hProcess, 1);
			return error;
		};

		// the path of the DLL goes into the new process, and a thread there loads it: kernel32 is at the same
		// address in every process of the same architecture, so our LoadLibraryW is its LoadLibraryW
		auto path = hook.wstring();
		auto bytes = (path.size() + 1) * sizeof(wchar_t);
		auto remote = VirtualAllocEx(process.hProcess, nullptr, bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
		if (!remote || !WriteProcessMemory(process.hProcess, remote, path.c_str(), bytes, nullptr))
			throw fail(L"Pass sighook.dll to the scanner");

		auto loadLibrary = reinterpret_cast<LPTHREAD_START_ROUTINE>(reinterpret_cast<void*>(GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "LoadLibraryW")));
		auto loader = Handle{ CreateRemoteThread(process.hProcess, nullptr, 0, loadLibrary, remote, 0, nullptr) };
		if (!loader)
			throw fail(L"Load sighook.dll into the scanner");

		WaitForSingleObject(loader.get(), INFINITE);
		auto module = DWORD{ 0 };
		GetExitCodeThread(loader.get(), &module);
		VirtualFreeEx(process.hProcess, remote, 0, MEM_RELEASE);
		if (!module) {
			TerminateProcess(process.hProcess, 1);
			throw Error{ L"The scanner could not load sighook.dll." };
		}

		ResumeThread(thread.get());
		return owned;
	}

	// the end of msssWrapper.log is what matters. it is UTF-16: keep the byte order mark and read from an even offset
	std::string read_log(const std::filesystem::path& path)
	{
		auto file = Handle{ CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr) };
		if (file.get() == INVALID_HANDLE_VALUE) {
			file.release();
			log(L"no " + path.wstring());
			return {};
		}

		auto size = LARGE_INTEGER{};
		GetFileSizeEx(file.get(), &size);
		constexpr auto limit = LONGLONG{ 8 << 20 };

		auto head = std::string(2, '\0');
		auto read = DWORD{ 0 };
		ReadFile(file.get(), head.data(), 2, &read, nullptr);
		auto utf16 = read == 2 && head == "\xFF\xFE";

		auto start = LARGE_INTEGER{};
		start.QuadPart = size.QuadPart > limit ? (size.QuadPart - limit) & ~LONGLONG{ 1 } : 0;
		SetFilePointerEx(file.get(), start, nullptr, FILE_BEGIN);
		auto text = std::string(static_cast<std::size_t>(size.QuadPart - start.QuadPart), '\0');
		ReadFile(file.get(), text.data(), static_cast<DWORD>(text.size()), &read, nullptr);
		text.resize(read);

		return utf16 && start.QuadPart > 0 ? head + text : text;
	}
}

task<ScanOutcome> Scanner::Run(ScanRequest request)
{
	auto arguments = std::vector<std::wstring>{ L"-Threshold", L"-AutoScan", L"-Inbox", L"-ConsoleUi" };
	if (request.definitions) {
		arguments.insert(arguments.end(), { L"-sigPath", request.definitions->package_directory.wstring() });
		SetEnvironmentVariableW(L"SIGHOOK_DIR", request.definitions->unpacked_directory.c_str());
	}
	if (request.name_target)
		arguments.insert(arguments.end(), { L"-targetOS", request.target.drive + L"\\Windows" });

	// read by sighook.dll in the scanner, which inherits our environment
	SetEnvironmentVariableW(L"SIGHOOK_SCANTYPE", request.type == ScanType::full ? L"full" : L"quick");
	SetEnvironmentVariableW(L"SIGHOOK_LOG", hook_log_file().c_str());

	auto executable = scanner_directory() / L"OfflineScannerShell.exe";
	log(L"scan: " + command_line(executable, arguments));
	auto started = co_await m_Worker.Run([&] { return start_with_hook(executable, arguments); });

	auto process = boost::asio::windows::object_handle{ co_await boost::asio::this_coro::executor, started.release() };
	co_await process.async_wait(boost::asio::use_awaitable);

	auto outcome = ScanOutcome{};
	auto exitCode = DWORD{ 0 };
	if (!GetExitCodeProcess(process.native_handle(), &exitCode))
		throw last_error(L"Read the scanner's result");

	outcome.exit_code = exitCode;
	log(std::format(L"scanner exit code 0x{:08X}", outcome.exit_code));
	outcome.log = co_await m_Worker.Run([&] { return read_log(scanner_log_folder(request.target.drive) / L"msssWrapper.log"); });
	co_return outcome;
}
