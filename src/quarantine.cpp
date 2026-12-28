#include "error.h"
#include "log.h"
#include "machine.h"
#include "paths.h"
#include "subprocess.h"
#include "win32.h"

#include <algorithm>
#include <array>
#include <format>
#include <memory>
#include <optional>
#include <tuple>
#include <utility>
#include <type_traits>

using namespace defender_offline;

namespace {
	// where the scanned Windows' SOFTWARE hive is loaded while we change it
	constexpr auto mount_name = L"DefenderOffline_SOFTWARE";

	struct KeyCloser
	{
		void operator()(HKEY key) const noexcept { RegCloseKey(key); }
	};
	using Key = std::unique_ptr<std::remove_pointer_t<HKEY>, KeyCloser>;

	// RegLoadKey needs both, and with them the key ACLs do not stand in the way (REG_OPTION_BACKUP_RESTORE)
	void enable_backup_privileges()
	{
		auto token = HANDLE{};
		if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token))
			throw last_error(L"Open the process token");

		auto owned = Handle{ token };
		for (auto name : { SE_BACKUP_NAME, SE_RESTORE_NAME }) {
			auto privileges = TOKEN_PRIVILEGES{};
			privileges.PrivilegeCount = 1;
			privileges.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
			if (!LookupPrivilegeValueW(nullptr, name, &privileges.Privileges[0].Luid))
				throw last_error(std::format(L"Look up {}", name));
			// succeeds without the privilege, too: only GetLastError tells
			if (!AdjustTokenPrivileges(token, FALSE, &privileges, 0, nullptr, nullptr) || GetLastError() != ERROR_SUCCESS)
				throw last_error(std::format(L"Enable {}", name));
		}
	}

	bool equal_ignoring_case(const std::wstring& a, const std::wstring& b)
	{
		return CompareStringOrdinal(a.c_str(), static_cast<int>(a.size()), b.c_str(), static_cast<int>(b.size()), TRUE) == CSTR_EQUAL;
	}

	// the key a hive file is loaded at already, from HKLM\SYSTEM\CurrentControlSet\Control\hivelist: its values are
	// "\REGISTRY\MACHINE\<key>" = "\Device\HarddiskVolume3\Windows\System32\config\SOFTWARE"
	std::optional<std::pair<HKEY, std::wstring>> find_loaded(const std::filesystem::path& file)
	{
		wchar_t device[MAX_PATH]{};
		auto drive = file.root_name().wstring();
		if (!QueryDosDeviceW(drive.c_str(), device, static_cast<DWORD>(std::size(device))))
			return {};
		auto wanted = std::wstring{ device } + file.wstring().substr(drive.size());

		auto list = HKEY{};
		if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\hivelist", 0, KEY_READ, &list) != ERROR_SUCCESS)
			return {};
		auto owned = Key{ list };
		for (auto index = DWORD{ 0 };; index++) {
			wchar_t name[512]{};
			wchar_t data[512]{};
			auto nameLength = static_cast<DWORD>(std::size(name));
			auto dataSize = static_cast<DWORD>(sizeof(data) - sizeof(wchar_t));
			auto type = DWORD{};
			auto code = RegEnumValueW(list, index, name, &nameLength, nullptr, &type, reinterpret_cast<BYTE*>(data), &dataSize);
			if (code == ERROR_NO_MORE_ITEMS) {
				log(std::format(L"{} is not in the hivelist", wanted));
				return {};
			}
			if (code != ERROR_SUCCESS || type != REG_SZ || !equal_ignoring_case(data, wanted)) {
				log(std::format(L"hivelist: {} = {}", name, data));
				continue;
			}

			log(std::format(L"{} is loaded already, as {}", file.wstring(), name));
			for (auto [root, prefix] : { std::pair{ HKEY_LOCAL_MACHINE, std::wstring_view{ L"\\REGISTRY\\MACHINE\\" } }, std::pair{ HKEY_USERS, std::wstring_view{ L"\\REGISTRY\\USER\\" } } }) {
				auto key = std::wstring{ name };
				if (key.size() > prefix.size() && equal_ignoring_case(key.substr(0, prefix.size()), std::wstring{ prefix }))
					return std::pair{ root, key.substr(prefix.size()) };
			}
			return {};
		}
	}

	// the SOFTWARE hive of a Windows that is not running, loaded under HKLM for as long as this lives. the kernel
	// loads it, so a hive left dirty (Windows was switched off) is first repaired from its .LOG1/.LOG2, as at boot.
	// the scanner may still have it loaded: then it is changed where it is
	class Hive
	{
		HKEY m_Root = HKEY_LOCAL_MACHINE;
		std::wstring m_Name;
		bool m_Loaded = false;

	public:
		Hive(const std::filesystem::path& file, std::wstring name)
			: m_Name{ std::move(name) }
		{
			auto code = RegLoadKeyW(HKEY_LOCAL_MACHINE, m_Name.c_str(), file.c_str());
			if (code == ERROR_SUCCESS) {
				m_Loaded = true;
				return;
			}

			auto loaded = code == ERROR_SHARING_VIOLATION ? find_loaded(file) : std::nullopt;
			if (!loaded)
				throw system_error(L"Load " + file.wstring(), static_cast<std::uint32_t>(code));
			std::tie(m_Root, m_Name) = *loaded;
		}

		~Hive()
		{
			// unloading writes the changes to the file. one loaded by someone else is written now: it stays loaded
			// until the restart, and only a clean one would write it then
			if (m_Loaded) {
				if (auto code = RegUnLoadKeyW(m_Root, m_Name.c_str()); code != ERROR_SUCCESS)
					log(std::format(L"RegUnLoadKey {}: {}", m_Name, code));
			}
			else if (auto key = Open({})) {
				if (auto code = RegFlushKey(key.get()); code != ERROR_SUCCESS)
					log(std::format(L"RegFlushKey {}: {}", m_Name, code));
			}
		}

		Hive(const Hive&) = delete;
		Hive& operator=(const Hive&) = delete;

		Key Open(const std::wstring& subkey) const
		{
			auto key = HKEY{};
			auto code = RegOpenKeyExW(m_Root, (subkey.empty() ? m_Name : m_Name + L"\\" + subkey).c_str(), 0, KEY_READ, &key);
			return Key{ code == ERROR_SUCCESS ? key : nullptr };
		}

		Key Create(const std::wstring& subkey) const
		{
			auto key = HKEY{};
			auto code = RegCreateKeyExW(m_Root, (m_Name + L"\\" + subkey).c_str(), 0, nullptr, REG_OPTION_BACKUP_RESTORE, KEY_SET_VALUE, nullptr, &key, nullptr);
			if (code != ERROR_SUCCESS)
				throw system_error(L"Open SOFTWARE\\" + subkey, static_cast<std::uint32_t>(code));
			return Key{ key };
		}
	};

	struct Product
	{
		const wchar_t* key;     // under SOFTWARE\Microsoft and SOFTWARE\Policies\Microsoft
		const wchar_t* name;
		std::uint32_t first_build;
	};

	// Defender is an antivirus since Windows 8. Windows 7 has Microsoft Security Essentials, if anything: its own
	// Windows Defender looks for spyware only, the threats it can find again are not the ones restored here
	constexpr auto products = std::array{
		Product{ L"Windows Defender", L"Microsoft Defender", 9200 },
		Product{ L"Microsoft Antimalware", L"Microsoft Security Essentials", 0 },
	};

	// Windows Security, the app with the windowsdefender: links, came with Windows 10 1703
	constexpr auto windows_security_build = std::uint32_t{ 15063 };

	// Defender's entry in Security Center (SOFTWARE\Microsoft\Security Center\Provider\Av, WMI root/SecurityCenter2)
	constexpr auto defender_provider = L"{D68DDC3A-831F-4fae-9E44-DA132C1ACF46}";
	// productState/STATE: this bit is set while the product's real-time protection is on
	constexpr auto provider_on = DWORD{ 0x1000 };

	// at logon, Windows Security opens the exclusions page once Defender has started: opened right at logon, it
	// showed "Page not available" or an empty window, until Get-MpComputerStatus reported AMServiceEnabled (30 to 50 s
	// after the logon here). nothing opens if Defender is turned off or passive, or if another antivirus is on: the
	// page would not show the exclusion working. after 5 minutes it gives up, silently.
	// cmd's start returns at once, so the logon does not wait for it
	std::wstring exclusions_command()
	{
		return std::format(L"cmd.exe /c start \"\" /b powershell.exe -NoProfile -WindowStyle Hidden -Command \""
			L"$end = (Get-Date).AddMinutes(5); while ((Get-Date) -lt $end) {{ "
			L"$service = Get-Service WinDefend -ErrorAction SilentlyContinue; if (-not $service -or $service.StartType -eq 'Disabled') {{ break }}; "
			L"if (Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction SilentlyContinue | "
			L"Where-Object {{ $_.instanceGuid -ne '{}' -and ($_.productState -band 0x{:X}) }}) {{ break }}; "
			L"$status = try {{ Get-MpComputerStatus -ErrorAction Stop }} catch {{ $null }}; if ($status.AMRunningMode -match 'Passive|EDR') {{ break }}; "
			L"if ($status.AMServiceEnabled -and $status.AntivirusEnabled) {{ Start-Process 'windowsdefender://exclusions/'; break }}; "
			L"Start-Sleep -Seconds 2 }}\"", defender_provider, provider_on);
	}

	// the antivirus products Security Center knew about at the last shutdown, for the log: whether another one is on
	void log_security_center(const Hive& hive)
	{
		auto av = hive.Open(L"Microsoft\\Security Center\\Provider\\Av");
		if (!av) {
			log(L"Security Center: no antivirus registered");
			return;
		}
		for (auto index = DWORD{ 0 };; ++index) {
			auto name = std::array<wchar_t, 64>{};
			auto length = static_cast<DWORD>(name.size());
			if (RegEnumKeyExW(av.get(), index, name.data(), &length, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS)
				break;
			auto display = std::array<wchar_t, 256>{};
			auto size = static_cast<DWORD>(sizeof(display) - sizeof(wchar_t));
			RegGetValueW(av.get(), name.data(), L"DISPLAYNAME", RRF_RT_REG_SZ, nullptr, display.data(), &size);
			auto state = DWORD{ 0 };
			size = sizeof(state);
			RegGetValueW(av.get(), name.data(), L"STATE", RRF_RT_REG_DWORD, nullptr, &state, &size);
			log(std::format(L"Security Center: {} {}, state 0x{:X} ({}){}", name.data(), display.data(), state, state & provider_on ? L"on" : L"off",
				equal_ignoring_case(name.data(), defender_provider) || !(state & provider_on) ? L"" : L": another antivirus is on, it may quarantine the file again"));
		}
	}

	// HKLM RunOnce: Explorer runs it at the next logon of an administrator (only one can remove the entry), and the
	// exclusions are an administrator's to remove anyway. it runs the entries one after another and waits for each
	void set_run_once(const Hive& hive, const wchar_t* name, const std::wstring& command, DWORD type)
	{
		auto key = hive.Create(L"Microsoft\\Windows\\CurrentVersion\\RunOnce");
		auto size = static_cast<DWORD>((command.size() + 1) * sizeof(wchar_t));
		if (auto code = RegSetValueExW(key.get(), name, 0, type, reinterpret_cast<const BYTE*>(command.c_str()), size); code != ERROR_SUCCESS)
			throw system_error(L"Write RunOnce", static_cast<std::uint32_t>(code));
		log(std::format(L"RunOnce {}: {}", name, command));
	}
}

task<RestoreResult> Quarantine::Restore(std::wstring path, std::wstring local_path)
{
	co_return co_await m_Worker.Run([&] {
		// -FilePath names the file as the quarantine knows it (the scanned Windows' view). -Path puts the copy where
		// that file is in Windows PE: without it, MpCmdRun would write to the drive letter the scanned Windows uses
		auto folder = std::filesystem::path{ local_path }.parent_path();
		auto error = std::error_code{};
		auto output = run_and_capture(scanner_directory() / L"MpCmdRun.exe", { L"-Restore", L"-FilePath", path, L"-Path", folder.wstring() });

		auto result = RestoreResult{};
		result.output = widen(output.text);
		result.restored = output.exit_code == 0 && output.text.find("was restored") != std::string::npos && std::filesystem::is_regular_file(local_path, error);
		log(std::format(L"restore {} to {}: exit code {}, {}", path, folder.wstring(), output.exit_code, result.restored ? L"restored" : L"failed"));
		return result;
	});
}

task<ExclusionResult> Quarantine::Exclude(Installation target, std::wstring path)
{
	co_return co_await m_Worker.Run([&] {
		auto result = ExclusionResult{};
		try {
			enable_backup_privileges();
			auto hive = Hive{ std::filesystem::path{ target.drive + L"\\" } / L"Windows" / L"System32" / L"config" / L"SOFTWARE", mount_name };
			for (const auto& product : products) {
				auto key = std::wstring{ L"Microsoft\\" } + product.key;
				// an unknown build (0) gets whatever it has
				if ((target.build && target.build < product.first_build) || !hive.Open(key))
					continue;

				// what Add-MpPreference -ExclusionPath writes: the path as the value's name, a DWORD 0
				auto paths = hive.Create(key + L"\\Exclusions\\Paths");
				auto zero = DWORD{ 0 };
				if (auto code = RegSetValueExW(paths.get(), path.c_str(), 0, REG_DWORD, reinterpret_cast<const BYTE*>(&zero), sizeof(zero)); code != ERROR_SUCCESS)
					throw system_error(L"Write the exclusion", static_cast<std::uint32_t>(code));
				log(std::format(L"excluded {} from {} scans: SOFTWARE\\{}\\Exclusions\\Paths on {}", path, product.name, key, target.drive));
				result.products.emplace_back(product.name);

				// a policy can make Defender ignore the exclusions set on the PC itself
				if (auto policy = hive.Open(std::wstring{ L"Policies\\Microsoft\\" } + product.key)) {
					auto value = DWORD{ 0 };
					auto size = DWORD{ sizeof(value) };
					if (RegQueryValueExW(policy.get(), L"DisableLocalAdminMerge", nullptr, nullptr, reinterpret_cast<BYTE*>(&value), &size) == ERROR_SUCCESS && value)
						log(std::format(L"{}: DisableLocalAdminMerge is set by policy, the exclusion may be ignored", product.name));
				}
			}
			log_security_center(hive);
			if (result.products.empty()) {
				log(std::format(L"no Microsoft antivirus that would quarantine {} again on {} (build {}): nothing excluded", path, target.drive, target.build));
				return result;
			}

			// at the next logon, the list of exclusions, where this one can be removed again
			if (std::ranges::contains(result.products, std::wstring{ L"Microsoft Defender" }) && target.build >= windows_security_build) {
				set_run_once(hive, L"DefenderOfflineExclusions", exclusions_command(), REG_SZ);
				result.reminder = true;
			}
			// Security Essentials has no link to its settings: its window, where Settings lists the excluded files
			auto essentials = std::filesystem::path{ target.drive + L"\\" } / L"Program Files" / L"Microsoft Security Client" / L"msseces.exe";
			auto error = std::error_code{};
			if (std::ranges::contains(result.products, std::wstring{ L"Microsoft Security Essentials" }) && std::filesystem::is_regular_file(essentials, error)) {
				set_run_once(hive, L"DefenderOfflineExclusions", L"\"%ProgramFiles%\\Microsoft Security Client\\msseces.exe\"", REG_EXPAND_SZ);
				result.reminder = true;
			}
		}
		catch (const std::exception& e) {
			result.error = describe(e);
			log(std::format(L"exclude {}: {}", path, result.error));
		}

		return result;
	});
}
