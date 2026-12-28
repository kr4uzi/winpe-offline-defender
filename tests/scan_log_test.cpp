#include "check.h"
#include "sample_log.h"
#include "scan_log.h"

using namespace defender_offline;

namespace {
	void finds_the_detection_of_the_last_run()
	{
		auto report = parse_scan_log(test::eicar_log());
		CHECK(report.found);
		CHECK(report.threat_count == 1);
		CHECK(report.result == L"0x00000000");
		CHECK(report.threats.size() == 1);

		const auto& eicar = report.threats.front();
		CHECK(eicar.name == L"Virus:DOS/EICAR_Test_File");
		CHECK(eicar.id == L"0x80008a1b");
		CHECK(eicar.action == L"Quarantine" && !eicar.action_failed);
		// the scanner lists the same file twice (as a startup entry and as a file)
		CHECK(eicar.files.size() == 1);
		CHECK(eicar.files.front().path == L"C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\eicar.com");
		CHECK(eicar.files.front().local_path == eicar.files.front().path);
	}

	void ignores_unknown_entries()
	{
		// their files are no detections, and their failed "Allow" belongs to nobody we show
		auto report = parse_scan_log(test::eicar_log());
		for (const auto& threat : report.threats) {
			CHECK(threat.name != L"Unknown");
			for (const auto& file : threat.files)
				CHECK(file.path.find(L"setup.exe") == std::wstring::npos && file.path.find(L"iscsiexe") == std::wstring::npos);
		}
	}

	void only_the_last_run_counts()
	{
		auto report = parse_scan_log(test::utf16(std::wstring{ test::eicar_run } + test::clean_run));
		CHECK(report.found && report.threats.empty() && report.threat_count == 0);
	}

	void starting_lines_are_no_runs()
	{
		// "STARTING CLEANING" after the last START must not start a new (empty) run
		auto report = parse_scan_log(test::utf16(test::eicar_run));
		CHECK(report.threats.size() == 1);
	}

	void keeps_the_two_paths_apart()
	{
		// a Windows that calls itself C: may be D: in Windows PE
		auto log = std::wstring{
			L"START\t2026/12/23 20:26:13:579 TID:1928 PID:1860\r\n"
			L"1: Found Trojan:Win32/Test (0x1234).\r\n"
			L"\tResource 1: Main OS based Path = C:\\Users\\a\\bad.exe  WinRE based Path = D:\\Users\\a\\bad.exe.\r\n"
			L"Remediation: Successfully completed action Remove on threat 0x1234.\r\n"
		};
		auto report = parse_scan_log(test::utf16(log));
		CHECK(report.threats.size() == 1);
		CHECK(report.threats.front().files.front().path == L"C:\\Users\\a\\bad.exe");
		CHECK(report.threats.front().files.front().local_path == L"D:\\Users\\a\\bad.exe");
		CHECK(report.threats.front().action == L"Remove");
	}

	void a_failure_is_kept_unless_something_worked()
	{
		auto log = std::wstring{
			L"START\t2026/12/23 20:26:13:579 TID:1928 PID:1860\r\n"
			L"1: Found Trojan:Win32/A (0x1).\r\n"
			L"2: Found Trojan:Win32/B (0x2).\r\n"
			L"Remediation: Failed for action Quarantine on threat 0x1. hr = 0x80070005.\r\n"
			L"Remediation: Successfully completed action Remove on threat 0x2.\r\n"
			L"Remediation: Failed for action Clean on threat 0x2. hr = 0x80070005.\r\n"
		};
		auto report = parse_scan_log(test::utf16(log));
		CHECK(report.threats.size() == 2);
		CHECK(report.threats[0].action == L"Quarantine" && report.threats[0].action_failed);
		CHECK(report.threats[1].action == L"Remove" && !report.threats[1].action_failed);
	}

	void reads_utf8_and_other_characters()
	{
		auto log = std::string{
			"START\t2026/12/23 20:26:13:579 TID:1928 PID:1860\n"
			"1: Found Trojan:Win32/Test (0x1234).\n"
			"\tResource 1: Main OS based Path = C:\\Users\\J\xC3\xBCrg\\bad.exe  WinRE based Path = C:\\Users\\J\xC3\xBCrg\\bad.exe.\n"
		};
		auto report = parse_scan_log(log);
		CHECK(report.threats.size() == 1 && report.threats.front().files.front().path == L"C:\\Users\\J\u00FCrg\\bad.exe");

		auto wide = parse_scan_log(test::utf16(L"START\t1\r\n1: Found Trojan:Win32/Test (0x1).\r\n\tResource 1: Main OS based Path = C:\\J\u00FCrg  WinRE based Path = C:\\J\u00FCrg.\r\n"));
		CHECK(wide.threats.size() == 1 && wide.threats.front().files.front().path == L"C:\\J\u00FCrg");
	}

	void without_a_run_nothing_is_found()
	{
		CHECK(!parse_scan_log({}).found);
		CHECK(!parse_scan_log(test::utf16(L"STARTING CLEANING\r\nsomething else\r\n")).found);
	}
}

int main()
{
	return test::run({
		{ "finds_the_detection_of_the_last_run", finds_the_detection_of_the_last_run },
		{ "ignores_unknown_entries", ignores_unknown_entries },
		{ "only_the_last_run_counts", only_the_last_run_counts },
		{ "starting_lines_are_no_runs", starting_lines_are_no_runs },
		{ "keeps_the_two_paths_apart", keeps_the_two_paths_apart },
		{ "a_failure_is_kept_unless_something_worked", a_failure_is_kept_unless_something_worked },
		{ "reads_utf8_and_other_characters", reads_utf8_and_other_characters },
		{ "without_a_run_nothing_is_found", without_a_run_nothing_is_found },
	});
}
