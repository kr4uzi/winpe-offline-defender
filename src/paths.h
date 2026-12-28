#pragma once

// where things are in the Windows PE image. scripts/build-wim.py puts them there:
//
//   X:\DefenderOffline\defender-offline.exe     this program, started by winpeshl.ini
//   X:\DefenderOffline\sighook.dll              loaded into the scanner
//   X:\DefenderOffline\Scanner\                 Microsoft's offline scanner (OfflineScannerShell.exe and the
//                                               Defender platform files it needs), plus Offreg.dll
//   X:\DefenderOffline\Definitions\mpam-fex64.exe   an empty placeholder: the scanner looks for a file of this name
//   X:\DefenderOffline\Definitions\unpacked\    mpengine.dll and the *.vdm files of a package built into the image
//   X:\Windows\System32\                     the same files from the PXE server, put there by wimboot; used in place
#include "win32.h"

#include <filesystem>
#include <string>

namespace defender_offline {
	inline std::filesystem::path scanner_directory() { return application_directory() / L"Scanner"; }
	inline std::filesystem::path definitions_directory() { return application_directory() / L"Definitions"; }
	// Microsoft's name for the definitions package of the scanner's architecture
	inline constexpr auto definitions_package_name = L"mpam-fex64.exe";
	inline std::filesystem::path unpacked_definitions_directory() { return definitions_directory() / L"unpacked"; }

	inline std::filesystem::path temp_directory() { return system_directory().parent_path() / L"Temp"; }
	inline std::filesystem::path log_file() { return temp_directory() / L"defender-offline.log"; }
	inline std::filesystem::path hook_log_file() { return temp_directory() / L"sighook.log"; }

	// the scanner keeps its logs, quarantine and history on the Windows it scans ("C:" as seen in Windows PE)
	inline std::filesystem::path scanner_data_folder(const std::wstring& drive) { return std::filesystem::path{ drive + L"\\" } / L"Windows" / L"Microsoft Antimalware"; }
	inline std::filesystem::path scanner_log_folder(const std::wstring& drive) { return scanner_data_folder(drive) / L"Support"; }
}
