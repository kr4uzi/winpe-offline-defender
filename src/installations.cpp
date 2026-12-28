#include "log.h"
#include "machine.h"
#include "paths.h"
#include "win32.h"

#include <cwchar>
#include <format>

using namespace defender_offline;

namespace {
	// offreg.dll reads a hive file without loading it. Windows PE has none of its own: we bring one
	class OfflineRegistry
	{
		using Open = DWORD(WINAPI*)(PCWSTR, HANDLE*);
		using Close = DWORD(WINAPI*)(HANDLE);
		using GetValue = DWORD(WINAPI*)(HANDLE, PCWSTR, PCWSTR, PDWORD, PVOID, PDWORD);

		HMODULE m_Library = nullptr;
		Open m_Open = nullptr;
		Close m_Close = nullptr;
		GetValue m_GetValue = nullptr;

	public:
		OfflineRegistry()
		{
			m_Library = LoadLibraryW((scanner_directory() / L"Offreg.dll").c_str());
			if (!m_Library)
				m_Library = LoadLibraryW(L"offreg.dll");
			if (!m_Library)
				return;

			m_Open = reinterpret_cast<Open>(reinterpret_cast<void*>(GetProcAddress(m_Library, "OROpenHive")));
			m_Close = reinterpret_cast<Close>(reinterpret_cast<void*>(GetProcAddress(m_Library, "ORCloseHive")));
			m_GetValue = reinterpret_cast<GetValue>(reinterpret_cast<void*>(GetProcAddress(m_Library, "ORGetValue")));
		}

		~OfflineRegistry()
		{
			if (m_Library)
				FreeLibrary(m_Library);
		}

		OfflineRegistry(const OfflineRegistry&) = delete;
		OfflineRegistry& operator=(const OfflineRegistry&) = delete;

		// ProductName and build number of the Windows whose SOFTWARE hive this is
		void Describe(const std::filesystem::path& hive, Installation& installation) const
		{
			if (!m_Open || !m_Close || !m_GetValue)
				return;

			auto handle = HANDLE{};
			if (auto code = m_Open(hive.c_str(), &handle); code != ERROR_SUCCESS) {
				log(std::format(L"OROpenHive {}: {}", hive.wstring(), code));
				return;
			}

			constexpr auto key = L"Microsoft\\Windows NT\\CurrentVersion";
			auto read = [&](const wchar_t* name) {
				wchar_t buffer[256]{};
				auto type = DWORD{};
				auto size = DWORD{ sizeof(buffer) - sizeof(wchar_t) };
				return m_GetValue(handle, key, name, &type, buffer, &size) == ERROR_SUCCESS && type == REG_SZ ? std::wstring{ buffer } : std::wstring{};
			};

			installation.name = read(L"ProductName");
			auto build = read(L"CurrentBuildNumber");
			if (build.empty())
				build = read(L"CurrentBuild");
			installation.build = static_cast<std::uint32_t>(std::wcstoul(build.c_str(), nullptr, 10));
			m_Close(handle);

			// Windows 11 still calls itself "Windows 10" in ProductName
			if (installation.build >= 22000 && installation.name.starts_with(L"Windows 10"))
				installation.name[9] = L'1';
		}
	};
}

task<std::vector<Installation>> Installations::Find()
{
	co_return co_await m_Worker.Run([] {
		auto registry = OfflineRegistry{};
		auto systemDrive = system_directory().root_name().wstring();
		auto found = std::vector<Installation>{};
		for (auto letter = L'C'; letter <= L'Z'; letter++) {
			auto drive = std::wstring{ letter, L':' };
			if (drive == systemDrive || GetDriveTypeW((drive + L"\\").c_str()) != DRIVE_FIXED)
				continue;

			auto hive = std::filesystem::path{ drive + L"\\" } / L"Windows" / L"System32" / L"config" / L"SOFTWARE";
			auto error = std::error_code{};
			if (!std::filesystem::is_regular_file(hive, error))
				continue;

			auto installation = Installation{};
			installation.drive = drive;
			registry.Describe(hive, installation);
			if (installation.name.empty())
				installation.name = L"Windows";
			log(std::format(L"Windows on {}: {}, build {}", drive, installation.name, installation.build));
			found.push_back(std::move(installation));
		}

		return found;
	});
}
