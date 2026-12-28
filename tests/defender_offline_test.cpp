#include "check.h"
#include "defender_offline.h"
#include "fake.h"
#include "sample_log.h"
#include "window.h"

#include <algorithm>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/use_future.hpp>

using namespace defender_offline;

namespace {
	// runs the application on the machine described by g_Machine, the way main() does
	int launch()
	{
		auto context = boost::asio::io_context{};
		auto window = Window{ context };
		auto application = DefenderOffline{ window };
		auto exitCode = boost::asio::co_spawn(context, application.Launch(), boost::asio::use_future);
		context.run();
		return exitCode.get();
	}

	// a machine whose scan finds the EICAR test file and quarantines it
	void prepare()
	{
		g_Machine = {};
		g_Machine.outcome = { 0, test::eicar_log() };
	}

	bool called(const std::string& name)
	{
		return std::ranges::find(g_Machine.calls, name) != g_Machine.calls.end();
	}

	void scans_quickly_when_nobody_answers()
	{
		prepare();
		CHECK(launch() == 0);

		auto expected = std::vector<std::string>{ "init", "find-windows", "find-locked", "definitions", "measure", "ask", "scan", "reboot" };
		CHECK(g_Machine.calls == expected);
		CHECK(g_Machine.question->installations == std::vector<std::wstring>{ L"Windows 11 Pro, build 26300 (C:)" });
		CHECK(g_Machine.question->definitions == L"1.467.130.0  (2026-12-22)");
		CHECK(g_Machine.question->full_details == L"All files on all drives. Estimated about 20 min.");
		CHECK(g_Machine.question->countdown == std::chrono::seconds{ 30 });
		CHECK(!g_Machine.question->locked && g_Machine.question->status.empty());

		CHECK(g_Machine.scans.size() == 1);
		const auto& scan = g_Machine.scans.front();
		CHECK(scan.type == ScanType::quick && scan.target.drive == L"C:" && !scan.name_target);
		CHECK(scan.definitions && scan.definitions->version == L"1.467.130.0");

		CHECK(g_Machine.heading == L"Scan finished: 1 threat found.");
		CHECK(g_Machine.summary == L"Quick scan of C: (Windows 11 Pro), took under a minute.");
		CHECK(g_Machine.rows.size() == 1);
		CHECK(g_Machine.rows.front().threat == L"Virus:DOS/EICAR_Test_File");
		CHECK(g_Machine.rows.front().action == L"Quarantined" && g_Machine.rows.front().restorable);
		CHECK(g_Machine.saved_logs == std::vector<std::wstring>{ L"C:" });
		CHECK(g_Machine.reboots == 1);
	}

	void scans_fully_when_asked()
	{
		prepare();
		g_Machine.choices = { { ScanChoice::Kind::start, ScanType::full, 0, {} } };
		CHECK(launch() == 0);
		CHECK(g_Machine.scans.size() == 1 && g_Machine.scans.front().type == ScanType::full);
		CHECK(g_Machine.summary.starts_with(L"Full scan of C:"));
	}

	void cancel_restarts_without_a_scan()
	{
		prepare();
		g_Machine.choices = { { ScanChoice::Kind::cancel, ScanType::quick, 0, {} } };
		CHECK(launch() == 0);
		CHECK(!called("scan") && g_Machine.reboots == 1);
		CHECK(g_Machine.saved_logs == std::vector<std::wstring>{ L"C:" });
	}

	void without_windows_there_is_nothing_to_scan()
	{
		prepare();
		g_Machine.installations.clear();
		CHECK(launch() == 0);
		CHECK(g_Machine.heading == L"No Windows installation found.");
		CHECK(!called("ask") && !called("scan") && g_Machine.reboots == 1);
	}

	void the_chosen_windows_is_named()
	{
		prepare();
		g_Machine.installations.push_back({ L"E:", L"Windows 10 Home", 19045 });
		g_Machine.choices = { { ScanChoice::Kind::start, ScanType::quick, 1, {} } };
		CHECK(launch() == 0);
		CHECK(g_Machine.question->installations.size() == 2);
		CHECK(g_Machine.question->installations[1] == L"Windows 10 Home, build 19045 (E:)");
		CHECK(g_Machine.scans.front().target.drive == L"E:" && g_Machine.scans.front().name_target);
		CHECK(g_Machine.saved_logs == std::vector<std::wstring>{ L"E:" });
	}

	void restores_a_file_after_asking()
	{
		prepare();
		g_Machine.actions = { { ResultAction::Kind::restore, 0 } };
		g_Machine.confirmations = { true };
		CHECK(launch() == 0);

		auto path = std::wstring{ L"C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\eicar.com" };
		CHECK(g_Machine.restores.size() == 1 && g_Machine.restores.front().first == path && g_Machine.restores.front().second == path);
		// the question says what comes with it
		CHECK(g_Machine.messages.front().contains(L"if malware is put at this path later, Defender does not detect it"));
		CHECK(g_Machine.messages.front().contains(L"Windows Security opens its list of exclusions"));
		CHECK(g_Machine.messages.front().contains(L"Another antivirus, if one is installed, may quarantine the file again"));
		// excluded in the Windows that was scanned, after the restore
		CHECK(g_Machine.exclusions.size() == 1 && g_Machine.exclusions.front().first.drive == L"C:" && g_Machine.exclusions.front().second == path);
		auto restore = std::ranges::find(g_Machine.calls, "restore");
		CHECK(restore != g_Machine.calls.end() && restore + 1 != g_Machine.calls.end() && restore[1] == "exclude");
		CHECK(g_Machine.rows.front().action == L"Restored, excluded" && !g_Machine.rows.front().restorable);
		CHECK(g_Machine.messages.back().starts_with(L"The file was restored and excluded from Microsoft Defender scans"));
		CHECK(g_Machine.messages.back().contains(L"That list opens at the next logon of an administrator, once Defender has started."));
		CHECK(g_Machine.messages.back().ends_with(L"the exclusion is for Defender only."));
		CHECK(g_Machine.messages.back().contains(L"Exclusions"));
		CHECK(g_Machine.reboots == 1);
	}

	void the_exclusion_goes_to_the_scanned_windows()
	{
		prepare();
		g_Machine.installations.push_back({ L"E:", L"Windows 7 Professional", 7601 });
		g_Machine.choices = { { ScanChoice::Kind::start, ScanType::quick, 1, {} } };
		g_Machine.exclusion = { { L"Microsoft Security Essentials" }, true, {} };
		g_Machine.actions = { { ResultAction::Kind::restore, 0 } };
		g_Machine.confirmations = { true };
		CHECK(launch() == 0);
		CHECK(g_Machine.exclusions.size() == 1 && g_Machine.exclusions.front().first.drive == L"E:" && g_Machine.exclusions.front().first.build == 7601);
		// Windows 7: the question speaks of Security Essentials
		CHECK(g_Machine.messages.front().contains(L"If Microsoft Security Essentials is installed"));
		CHECK(g_Machine.messages.back().starts_with(L"The file was restored and excluded from Microsoft Security Essentials scans"));
	}

	void a_failed_exclusion_still_restores()
	{
		prepare();
		g_Machine.exclusion = { {}, false, L"Load C:\\Windows\\System32\\config\\SOFTWARE: The process cannot access the file (0x00000020)" };
		g_Machine.actions = { { ResultAction::Kind::restore, 0 } };
		g_Machine.confirmations = { true };
		CHECK(launch() == 0);
		CHECK(g_Machine.rows.front().action == L"Restored" && !g_Machine.rows.front().restorable);
		CHECK(g_Machine.messages.back().starts_with(L"The file was restored, but it could not be excluded"));
		CHECK(g_Machine.messages.back().ends_with(L"(0x00000020)"));
	}

	void without_defender_nothing_is_excluded()
	{
		prepare();
		g_Machine.exclusion = {};
		g_Machine.actions = { { ResultAction::Kind::restore, 0 } };
		g_Machine.confirmations = { true };
		CHECK(launch() == 0);
		CHECK(g_Machine.rows.front().action == L"Restored");
		CHECK(g_Machine.messages.back().contains(L"nothing was excluded"));
	}

	void nothing_is_restored_without_a_yes()
	{
		prepare();
		g_Machine.actions = { { ResultAction::Kind::restore, 0 } };
		g_Machine.confirmations = { false };
		CHECK(launch() == 0);
		CHECK(g_Machine.restores.empty() && g_Machine.exclusions.empty() && g_Machine.rows.front().action == L"Quarantined");
	}

	void a_failed_restore_is_reported()
	{
		prepare();
		g_Machine.restore_works = false;
		g_Machine.actions = { { ResultAction::Kind::restore, 0 } };
		g_Machine.confirmations = { true };
		CHECK(launch() == 0);
		CHECK(g_Machine.restores.size() == 1 && g_Machine.rows.front().action == L"Quarantined" && g_Machine.rows.front().restorable);
		// nothing to exclude
		CHECK(g_Machine.exclusions.empty());
		CHECK(g_Machine.messages.back().starts_with(L"The file could not be restored."));
	}

	void without_definitions_the_installed_ones_are_used()
	{
		prepare();
		g_Machine.definitions.reset();
		CHECK(launch() == 0);
		CHECK(g_Machine.question->definitions == L"none provided: those of the installed Windows are used");
		CHECK(!g_Machine.scans.front().definitions);
	}

	void a_scan_without_a_log_did_not_run()
	{
		prepare();
		g_Machine.outcome = { 0x8007007E, {} };
		CHECK(launch() == 0);
		CHECK(g_Machine.heading == L"The scan did not run (error 0x8007007E).");
		CHECK(g_Machine.rows.empty() && g_Machine.reboots == 1);
	}

	// C: is locked: the start screen asks for its recovery key, and nothing starts by itself
	void prepare_locked()
	{
		prepare();
		g_Machine.locked = { { L"C:", L"\\\\?\\Volume{c0ffee}\\", { L"1A2B3C4D" } } };
		g_Machine.unlocked_installations = std::move(g_Machine.installations);
		g_Machine.installations.clear();
	}

	ScanChoice unlock(std::wstring key)
	{
		return { ScanChoice::Kind::unlock, ScanType::quick, 0, std::move(key) };
	}

	void a_locked_drive_is_unlocked_with_its_recovery_key()
	{
		prepare_locked();
		g_Machine.choices = { unlock(L"111111222222333333444444555555666666000000123453"), { ScanChoice::Kind::start, ScanType::quick, 0, {} } };
		CHECK(launch() == 0);

		CHECK(g_Machine.questions.size() == 2);
		const auto& asked = g_Machine.questions.front();
		CHECK(asked.locked && asked.locked->heading == L"C: is encrypted with BitLocker and locked.");
		CHECK(asked.locked->details.contains(L"Recovery key ID: 1A2B3C4D."));
		CHECK(asked.locked->details.contains(L"aka.ms/myrecoverykey"));
		CHECK(asked.countdown == std::chrono::seconds{ 0 });
		CHECK(asked.installations == std::vector<std::wstring>{ L"none found yet: a drive is locked" });

		// dashes are put in: the key goes to BitLocker as Windows shows it
		CHECK(g_Machine.unlocks == (std::vector<std::pair<std::wstring, std::wstring>>{ { L"C:", g_Machine.recovery_key } }));
		const auto& after = g_Machine.questions.back();
		CHECK(!after.locked && after.countdown == std::chrono::seconds{ 0 } && after.status == L"C: is unlocked.");
		CHECK(after.installations == std::vector<std::wstring>{ L"Windows 11 Pro, build 26300 (C:)" });
		CHECK(g_Machine.scans.size() == 1 && g_Machine.scans.front().target.drive == L"C:");
		CHECK(g_Machine.heading == L"Scan finished: 1 threat found.");
		CHECK(!g_Machine.summary.contains(L"not scanned"));
	}

	void a_wrong_key_can_be_tried_again()
	{
		prepare_locked();
		g_Machine.choices = { unlock(L"000000-000000-000000-000000-000000-000000-000000-000000"), unlock(g_Machine.recovery_key),
			{ ScanChoice::Kind::start, ScanType::quick, 0, {} } };
		CHECK(launch() == 0);
		CHECK(g_Machine.unlocks.size() == 2);
		CHECK(g_Machine.messages.size() == 1 && g_Machine.messages.front().starts_with(L"This recovery key does not unlock C:."));
		CHECK(g_Machine.questions.size() == 3 && g_Machine.questions[1].locked);
		CHECK(g_Machine.scans.size() == 1);
	}

	void a_mistyped_key_is_not_tried()
	{
		prepare_locked();
		g_Machine.choices = { unlock(L"111111-222222-333333-444444-555555-666666-000000-123454"), unlock(L"12345") };
		CHECK(launch() == 0);
		CHECK(g_Machine.unlocks.empty());
		CHECK(g_Machine.messages.size() == 2);
		CHECK(g_Machine.messages[0] == L"That is not a BitLocker recovery key. Group 8 (123454) is not right: check it.");
		CHECK(g_Machine.messages[1] == L"That is not a BitLocker recovery key. A recovery key has 48 digits, in 8 groups of 6. This has 5.");
		// no answer left: Cancel. nothing was scanned
		CHECK(!called("scan") && g_Machine.reboots == 1);
	}

	void a_locked_drive_can_be_left_out()
	{
		prepare();
		g_Machine.locked = { { L"D:", L"\\\\?\\Volume{d0ffee}\\", { L"5E6F7A8B" } } };
		g_Machine.choices = { { ScanChoice::Kind::skip, ScanType::quick, 0, {} }, { ScanChoice::Kind::start, ScanType::full, 0, {} } };
		CHECK(launch() == 0);
		CHECK(g_Machine.questions.size() == 2);
		CHECK(g_Machine.questions.front().locked && g_Machine.questions.front().countdown == std::chrono::seconds{ 0 });
		CHECK(g_Machine.questions.front().installations == std::vector<std::wstring>{ L"Windows 11 Pro, build 26300 (C:)" });
		const auto& after = g_Machine.questions.back();
		CHECK(!after.locked && after.countdown == std::chrono::seconds{ 0 } && after.status == L"D: was not scanned: locked (BitLocker).");
		CHECK(g_Machine.unlocks.empty());
		CHECK(g_Machine.scans.size() == 1 && g_Machine.scans.front().type == ScanType::full);
		CHECK(g_Machine.summary.ends_with(L"\nD: was not scanned: locked (BitLocker)."));
	}

	void leaving_out_the_only_windows_ends_the_run()
	{
		prepare_locked();
		g_Machine.choices = { { ScanChoice::Kind::skip, ScanType::quick, 0, {} } };
		CHECK(launch() == 0);
		CHECK(g_Machine.heading == L"No Windows installation found.");
		CHECK(g_Machine.summary == L"C: was not scanned: locked (BitLocker).");
		CHECK(!called("scan") && !called("measure") && g_Machine.reboots == 1);
	}

	void recovery_keys_are_checked()
	{
		CHECK(check_recovery_key(L" 111111 222222-333333 444444-555555-666666-000000-123453 ").key == L"111111-222222-333333-444444-555555-666666-000000-123453");
		CHECK(check_recovery_key(L"720907-000000-000000-000000-000000-000000-000000-000000").problem == L"Group 1 (720907) is not right: check it.");
		CHECK(check_recovery_key(L"11111a-222222-333333-444444-555555-666666-000000-123453").problem.starts_with(L"A recovery key has only digits"));
		CHECK(check_recovery_key(L"").key.empty());
		CHECK(describe_skipped({ L"D:", L"E:", L"F:" }) == L"D:, E: and F: were not scanned: locked (BitLocker).");
		CHECK(describe_locked({ L"E:", L"x", {} }).details.starts_with(L"It has no recovery key"));
	}

	void a_failure_is_shown_before_the_restart()
	{
		prepare();
		g_Machine.fail_at = "scan";
		CHECK(launch() == 1);
		CHECK(g_Machine.heading == L"The scan could not be done.");
		CHECK(g_Machine.summary == L"Fake failure in scan");
		CHECK(g_Machine.reboots == 1);
	}
}

int main()
{
	return test::run({
		{ "scans_quickly_when_nobody_answers", scans_quickly_when_nobody_answers },
		{ "scans_fully_when_asked", scans_fully_when_asked },
		{ "cancel_restarts_without_a_scan", cancel_restarts_without_a_scan },
		{ "without_windows_there_is_nothing_to_scan", without_windows_there_is_nothing_to_scan },
		{ "the_chosen_windows_is_named", the_chosen_windows_is_named },
		{ "restores_a_file_after_asking", restores_a_file_after_asking },
		{ "the_exclusion_goes_to_the_scanned_windows", the_exclusion_goes_to_the_scanned_windows },
		{ "a_failed_exclusion_still_restores", a_failed_exclusion_still_restores },
		{ "without_defender_nothing_is_excluded", without_defender_nothing_is_excluded },
		{ "nothing_is_restored_without_a_yes", nothing_is_restored_without_a_yes },
		{ "a_failed_restore_is_reported", a_failed_restore_is_reported },
		{ "without_definitions_the_installed_ones_are_used", without_definitions_the_installed_ones_are_used },
		{ "a_scan_without_a_log_did_not_run", a_scan_without_a_log_did_not_run },
		{ "a_failure_is_shown_before_the_restart", a_failure_is_shown_before_the_restart },
		{ "a_locked_drive_is_unlocked_with_its_recovery_key", a_locked_drive_is_unlocked_with_its_recovery_key },
		{ "a_wrong_key_can_be_tried_again", a_wrong_key_can_be_tried_again },
		{ "a_mistyped_key_is_not_tried", a_mistyped_key_is_not_tried },
		{ "a_locked_drive_can_be_left_out", a_locked_drive_can_be_left_out },
		{ "leaving_out_the_only_windows_ends_the_run", leaving_out_the_only_windows_ends_the_run },
		{ "recovery_keys_are_checked", recovery_keys_are_checked },
	});
}
