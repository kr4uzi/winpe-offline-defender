#include "subprocess.h"
#include "win32.h"

#include <cstddef>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/asio/windows/object_handle.hpp>

using namespace defender_offline;

namespace {
	struct AttributeListDeleter
	{
		void operator()(LPPROC_THREAD_ATTRIBUTE_LIST list) const noexcept { DeleteProcThreadAttributeList(list); }
	};

	// starts a hidden child whose stdin is NUL and whose stdout and stderr go to `output`
	Handle start_process(const std::filesystem::path& executable, const std::vector<std::wstring>& arguments, HANDLE output)
	{
		auto security = SECURITY_ATTRIBUTES{ sizeof(SECURITY_ATTRIBUTES), nullptr, TRUE };
		auto nulDevice = CreateFileW(L"NUL", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, &security, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
		if (nulDevice == INVALID_HANDLE_VALUE)
			throw last_error(L"Open child process streams");

		auto nul = Handle{ nulDevice };
		if (!output)
			output = nul.get();

		// the child inherits these handles, and none of ours
		auto size = SIZE_T{ 0 };
		InitializeProcThreadAttributeList(nullptr, 1, 0, &size);
		auto storage = std::vector<std::byte>(size);
		auto attributes = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(storage.data());
		if (!InitializeProcThreadAttributeList(attributes, 1, 0, &size))
			throw last_error(L"Initialize child process attributes");

		auto attributeOwner = std::unique_ptr<_PROC_THREAD_ATTRIBUTE_LIST, AttributeListDeleter>{ attributes };
		HANDLE inherited[]{ nul.get(), output };
		auto count = output == nul.get() ? 1 : 2;
		if (!UpdateProcThreadAttribute(attributes, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, inherited, count * sizeof(HANDLE), nullptr, nullptr))
			throw last_error(L"Set child process handles");

		auto startup = STARTUPINFOEXW{};
		startup.StartupInfo.cb = sizeof(startup);
		startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
		startup.StartupInfo.wShowWindow = SW_HIDE;
		startup.StartupInfo.hStdInput = nul.get();
		startup.StartupInfo.hStdOutput = output;
		startup.StartupInfo.hStdError = output;
		startup.lpAttributeList = attributes;

		auto commandLine = command_line(executable, arguments);
		auto process = PROCESS_INFORMATION{};
		if (!CreateProcessW(executable.c_str(), commandLine.data(), nullptr, nullptr, TRUE, CREATE_NO_WINDOW | EXTENDED_STARTUPINFO_PRESENT, nullptr, nullptr, &startup.StartupInfo, &process))
			throw last_error(L"Start " + executable.filename().wstring());

		CloseHandle(process.hThread);
		return Handle{ process.hProcess };
	}
}

std::wstring defender_offline::quote(const std::wstring_view& argument)
{
	// backslashes are literal, unless they are followed by a quote
	auto result = std::wstring{ L"\"" };
	auto slashes = std::size_t{ 0 };
	for (auto character : argument) {
		if (character == L'\\') {
			slashes++;
			continue;
		}

		result.append(character == L'"' ? slashes * 2 + 1 : slashes, L'\\');
		result += character;
		slashes = 0;
	}

	result.append(slashes * 2, L'\\');
	return result + L'"';
}

std::wstring defender_offline::command_line(const std::filesystem::path& executable, const std::vector<std::wstring>& arguments)
{
	auto result = quote(executable.wstring());
	for (const auto& argument : arguments)
		result += L" " + quote(argument);

	return result;
}

task<void> defender_offline::run_process(std::filesystem::path executable, std::vector<std::wstring> arguments)
{
	// a process handle gets signaled when the process exits: that is something asio can wait for
	auto process = boost::asio::windows::object_handle{ co_await boost::asio::this_coro::executor, ::start_process(executable, arguments, nullptr).release() };
	co_await process.async_wait(boost::asio::use_awaitable);

	auto exitCode = DWORD{ 0 };
	if (!GetExitCodeProcess(process.native_handle(), &exitCode))
		throw last_error(L"Read process result");

	if (exitCode != ERROR_SUCCESS)
		throw system_error(executable.filename().wstring() + L" failed", exitCode);
}

ProcessOutput defender_offline::run_and_capture(const std::filesystem::path& executable, const std::vector<std::wstring>& arguments)
{
	auto security = SECURITY_ATTRIBUTES{ sizeof(SECURITY_ATTRIBUTES), nullptr, TRUE };
	auto readEnd = HANDLE{};
	auto writeEnd = HANDLE{};
	if (!CreatePipe(&readEnd, &writeEnd, &security, 0))
		throw last_error(L"Create output pipe");

	auto reader = Handle{ readEnd };
	auto writer = Handle{ writeEnd };
	SetHandleInformation(readEnd, HANDLE_FLAG_INHERIT, 0);

	auto process = ::start_process(executable, arguments, writeEnd);
	// only the child holds the write end now: reading ends when it exits
	writer.reset();

	auto result = ProcessOutput{};
	char buffer[4096];
	auto read = DWORD{ 0 };
	while (ReadFile(readEnd, buffer, sizeof(buffer), &read, nullptr) && read)
		result.text.append(buffer, read);

	WaitForSingleObject(process.get(), INFINITE);
	auto exitCode = DWORD{ 0 };
	if (!GetExitCodeProcess(process.get(), &exitCode))
		throw last_error(L"Read process result");

	result.exit_code = exitCode;
	return result;
}
