#pragma once

#include <string>
#include <string_view>

// msssWrapper.log the way the scanner writes it: UTF-16LE with a byte order mark, CRLF line ends. the text follows
// a real run (definitions 1.467.130.0) that found the EICAR test file in the Startup folder; the "Unknown" entries
// are what the engine lists for files it could not look up without the cloud
namespace test {
	inline std::string utf16(std::wstring_view text)
	{
		auto bytes = std::string{ "\xFF\xFE" };
		for (auto character : text) {
			bytes += static_cast<char>(character & 0xFF);
			bytes += static_cast<char>((character >> 8) & 0xFF);
		}

		return bytes;
	}

	inline constexpr auto clean_run =
		L"START\t2026/12/23 22:01:01:630 TID:1928 PID:1860\r\n"
		L"Loading offline registry library returned 0x00000000\r\n"
		L"CALLBACK: Scan complete.  hResult=0x0, threat count=0\r\n"
		L"Scan completed successfully, attempting to clean any active malware.  Number of threats from scan: 0\r\n"
		L"Offline scan completed with 0x00000000\r\n";

	inline constexpr auto eicar_run =
		L"START\t2026/12/23 22:44:12:101 TID:1856 PID:1776\r\n"
		L"Searching for signatures. Default signature path: \"X:\\DefenderOffline\\Definitions\"\r\n"
		L"Found definitions file in 'X:\\DefenderOffline\\Definitions\\mpam-fex64.exe'\r\n"
		L"INFO\t2026/12/23 22:48:49:805 TID:1856 PID:1776\r\n"
		L"CALLBACK: Scan complete.  hResult=0x0, threat count=1\r\n"
		L"Scan completed successfully, attempting to clean any active malware.  Number of threats from scan: 1\r\n"
		L"STARTING LIST OF DETECTED THREATS:\r\n"
		L"1: Found Virus:DOS/EICAR_Test_File (0x80008a1b).\r\n"
		L"\tResource 1: Main OS based Path = C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\eicar.com  WinRE based Path = C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\eicar.com.\r\n"
		L"\tResource 2: Main OS based Path = C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\eicar.com  WinRE based Path = C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\eicar.com.\r\n"
		L"2: Found Unknown (0x3882c9577ffffffe).\r\n"
		L"\tResource 1: Main OS based Path = C:\\users\\user\\Desktop\\setup.exe  WinRE based Path = c:\\users\\user\\Desktop\\setup.exe.\r\n"
		L"3: Found Unknown (0xdbde07f27ffffffe).\r\n"
		L"\tResource 1: Main OS based Path = C:\\Windows\\system32\\iscsiexe.dll  WinRE based Path = C:\\Windows\\system32\\iscsiexe.dll.\r\n"
		L"\tResource 2:   WinRE based Path = HKLM\\SYSTEM\\CURRENTCONTROLSET\\SERVICES\\MSiSCSI.\r\n"
		L"LIST OF DETECTED THREATS COMPLETE. Found 0 threats requiring user-defined action.\r\n"
		L"STARTING CLEANING (using default action on all detected threats):\r\n"
		L"INFO\t2026/12/23 22:48:51:211 TID:1856 PID:1776\r\n"
		L"STARTING CLEANING (repeated by the scanner)\r\n"
		L"Remediation: Failed for action Allow on threat 0x3882c9577ffffffe. hr = 0x0.\r\n"
		L"Remediation: Successfully completed action Quarantine on threat 0x80008a1b.\r\n"
		L"CLEANING COMPLETE.\r\n"
		L"RunCallisto returned 0x00000000\r\n"
		L"Offline scan completed with 0x00000000\r\n";

	inline std::string eicar_log()
	{
		return utf16(std::wstring{ clean_run } + eicar_run);
	}
}
