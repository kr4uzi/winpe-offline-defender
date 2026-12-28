#include "defender_offline.h"
#include "error.h"
#include "estimate.h"
#include "log.h"
#include "window.h"

#include <algorithm>
#include <format>
#include <ranges>

using namespace defender_offline;

std::wstring defender_offline::describe(const Installation& installation)
{
	return installation.build
		? std::format(L"{}, build {} ({})", installation.name, installation.build, installation.drive)
		: std::format(L"{} ({})", installation.name, installation.drive);
}

std::wstring defender_offline::describe(const std::optional<DefinitionSet>& definitions)
{
	if (!definitions)
		return L"none provided: those of the installed Windows are used";

	auto version = definitions->version.empty() ? std::wstring{ L"unknown version" } : definitions->version;
	return definitions->date.empty() ? version : std::format(L"{}  ({})", version, definitions->date);
}

std::wstring defender_offline::describe_full_scan(const DiskUsage& usage)
{
	// the file count and the disk's speed feed the estimate, the screen shows only its result
	return std::format(L"All files on all drives. Estimated {}.", format_estimate(estimate_full_scan(usage.used_bytes, usage.files, usage.read_megabytes_per_second)));
}

std::wstring defender_offline::describe_action(const Detection& detection)
{
	if (detection.action.empty())
		return L"No action";
	if (detection.action_failed)
		return L"Failed";
	if (detection.action == L"Quarantine")
		return L"Quarantined";
	if (detection.action == L"Remove")
		return L"Removed";
	if (detection.action == L"Clean")
		return L"Cleaned";

	return detection.action;
}

std::vector<ResultFile> defender_offline::result_files(const ScanReport& report)
{
	auto files = std::vector<ResultFile>{};
	for (const auto& threat : report.threats) {
		auto quarantined = threat.action == L"Quarantine" && !threat.action_failed;
		// a threat without a file (a registry entry, a process) still gets its row
		if (threat.files.empty())
			files.push_back({ threat.name, {}, describe_action(threat), false });
		for (const auto& file : threat.files)
			files.push_back({ threat.name, file, describe_action(threat), quarantined });
	}

	return files;
}

std::wstring defender_offline::result_heading(const ScanReport& report, std::uint32_t exit_code)
{
	if (!report.found)
		return std::format(L"The scan did not run (error 0x{:08X}).", exit_code);

	auto threats = report.threats.size();
	if (threats == 1)
		return L"Scan finished: 1 threat found.";
	if (threats > 1)
		return std::format(L"Scan finished: {} threats found.", threats);
	if (exit_code == 0)
		return L"Scan finished: no threats found.";

	return std::format(L"The scan did not complete (error 0x{:08X}).", exit_code);
}

std::wstring defender_offline::restore_question(const Installation& target, const std::wstring& path)
{
	// Windows 7: Defender is an antivirus since Windows 8
	if (target.build && target.build < 9200)
		return std::format(L"Restore this file to where it was?\n\n{}\n\n"
			L"If Microsoft Security Essentials is installed, the file is excluded from its scans, so that it does not quarantine "
			L"the file again. An excluded file is not scanned any more: if malware is put at this path later, it is not detected "
			L"there. It can be removed in Microsoft Security Essentials (Settings, Excluded files and locations), which opens at the "
			L"next logon of an administrator. Another antivirus, if one is installed, may quarantine the file again.\n\n"
			L"Only do this if you are sure the file is safe.", path);

	return std::format(L"Restore this file to where it was?\n\n{}\n\n"
		L"So that Microsoft Defender in Windows does not quarantine it again, the file is excluded from its scans. Defender does not "
		L"scan it any more: if malware is put at this path later, Defender does not detect it there. At the next logon of an "
		L"administrator, once Defender has started, Windows Security opens its list of exclusions, where the exclusion can be "
		L"removed. Another antivirus, if one is installed, may quarantine the file again: the exclusion is for Defender only.\n\n"
		L"Only do this if you are sure the file is safe.", path);
}

std::wstring defender_offline::describe_restored(const ExclusionResult& exclusion)
{
	auto defender = std::ranges::contains(exclusion.products, std::wstring{ L"Microsoft Defender" });
	auto essentials = std::ranges::contains(exclusion.products, std::wstring{ L"Microsoft Security Essentials" });
	if (essentials)
		return L"The file was restored and excluded from Microsoft Security Essentials scans, so that it does not quarantine it again."
			L"\n\nTo scan the file again, remove it in Microsoft Security Essentials: Settings, Excluded files and locations."
			+ std::wstring{ exclusion.reminder ? L" It opens at the next logon of an administrator." : L"" }
			+ L"\n\nAnother antivirus, if one is installed, may quarantine the file again.";
	if (defender)
		return L"The file was restored and excluded from Microsoft Defender scans, so that Windows does not quarantine it again."
			L"\n\nTo scan the file again, remove the exclusion in Windows Security: Virus & threat protection settings, Exclusions."
			+ std::wstring{ exclusion.reminder ? L" That list opens at the next logon of an administrator, once Defender has started." : L"" }
			+ L"\n\nAnother antivirus, if one is installed, may quarantine the file again: the exclusion is for Defender only.";
	if (!exclusion.error.empty())
		return L"The file was restored, but it could not be excluded from Microsoft Defender scans, so Defender in Windows will "
			L"probably quarantine it again. Add an exclusion for it in Windows Security.\n\n" + exclusion.error;

	return L"The file was restored. That Windows has no Microsoft antivirus that would quarantine it again (the Windows Defender of "
		L"Windows 7 looks for spyware only), so nothing was excluded from scanning. Another antivirus, if one is installed, may "
		L"quarantine it again.";
}

RecoveryKeyCheck defender_offline::check_recovery_key(const std::wstring_view& input)
{
	auto digits = std::wstring{};
	for (auto character : input) {
		if (character >= L'0' && character <= L'9')
			digits += character;
		else if (character != L'-' && character != L' ' && character != L'\t')
			return { {}, L"A recovery key has only digits (and dashes between its groups)." };
	}
	if (digits.size() != 48)
		return { {}, std::format(L"A recovery key has 48 digits, in 8 groups of 6. This has {}.", digits.size()) };

	auto key = std::wstring{};
	for (auto group = std::size_t{ 0 }; group < 8; group++) {
		auto block = digits.substr(group * 6, 6);
		auto value = std::stoul(block);
		if (value % 11 || value / 11 > 0xFFFF)
			return { {}, std::format(L"Group {} ({}) is not right: check it.", group + 1, block) };
		if (group)
			key += L'-';
		key += block;
	}

	return { key, {} };
}

ScanQuestion::Locked defender_offline::describe_locked(const LockedVolume& volume)
{
	auto locked = ScanQuestion::Locked{};
	locked.heading = std::format(L"{} is encrypted with BitLocker and locked.", volume.drive);
	if (volume.key_ids.empty()) {
		locked.details = L"It has no recovery key, so it cannot be unlocked here. Scan without it, or cancel.";
		return locked;
	}

	auto ids = std::wstring{};
	for (const auto& id : volume.key_ids)
		ids += (ids.empty() ? L"" : L", ") + id;
	locked.details = std::format(L"To scan it, enter its recovery key (48 digits). Recovery key ID: {}.\n"
		L"The key with this ID is in the Microsoft account (aka.ms/myrecoverykey), on a printout or in a saved file, "
		L"or with the PC's administrator.", ids);
	return locked;
}

std::wstring defender_offline::describe_skipped(const std::vector<std::wstring>& drives)
{
	if (drives.empty())
		return {};

	auto list = std::wstring{};
	for (auto index = std::size_t{ 0 }; index < drives.size(); index++)
		list += (index == 0 ? L"" : index + 1 == drives.size() ? L" and " : L", ") + drives[index];
	return std::format(L"{} {} not scanned: locked (BitLocker).", list, drives.size() == 1 ? L"was" : L"were");
}

DefenderOffline::DefenderOffline(Window& window, std::chrono::seconds countdown)
	: m_Window{ window }, m_Countdown{ countdown }
{

}

task<int> DefenderOffline::Launch()
{
	// co_await is not allowed in a catch block: the error is shown after it
	auto failure = std::wstring{};
	try {
		co_await Scan();
		co_return 0;
	}
	catch (const std::exception& e) {
		failure = describe(e);
	}

	log(L"failed: " + failure);
	m_Window.ShowResult(L"The scan could not be done.", failure, {}, {});
	co_await WaitForRestart();
	co_return 1;
}

task<void> DefenderOffline::Scan()
{
	m_Window.ShowProgress(L"Preparing: starting devices\u2026");
	co_await m_WinPE.Init();

	m_Window.ShowProgress(L"Preparing: looking for Windows\u2026");
	auto installations = co_await m_Installations.Find();
	auto locked = co_await m_BitLocker.FindLocked();
	if (installations.empty() && locked.empty()) {
		m_Window.ShowResult(L"No Windows installation found.", L"The scan needs a Windows installed on an internal disk.", {}, {});
		co_await WaitForRestart();
		co_return;
	}

	m_Window.ShowProgress(L"Preparing: definitions and disk speed\u2026");
	auto definitions = co_await m_Definitions.Prepare();
	auto usage = installations.empty() ? DiskUsage{} : co_await m_Disks.Measure(installations.front().drive);

	// with a locked drive someone has to type its key: nothing starts by itself in this run, not even later
	auto countdown = locked.empty() ? m_Countdown : std::chrono::seconds{ 0 };
	auto skipped = std::vector<std::wstring>{};
	auto status = std::wstring{};
	auto choice = ScanChoice{};
	while (true) {
		auto question = ScanQuestion{};
		question.installations = installations | std::views::transform([](const auto& installation) { return describe(installation); }) | std::ranges::to<std::vector>();
		if (question.installations.empty())
			question.installations.push_back(L"none found yet: a drive is locked");
		question.definitions = describe(definitions);
		question.quick_details = L"Autostart locations, system folders and running programs.\nTakes a few minutes.";
		question.full_details = describe_full_scan(usage);
		question.countdown = countdown;
		question.status = status.empty() ? describe_skipped(skipped) : status;
		if (!locked.empty())
			question.locked = describe_locked(locked.front());
		choice = co_await m_Window.AskScan(std::move(question));
		status.clear();

		if (choice.kind == ScanChoice::Kind::skip && !locked.empty()) {
			log(std::format(L"BitLocker: {} skipped, it is not scanned", locked.front().drive));
			skipped.push_back(locked.front().drive);
			locked.erase(locked.begin());
			if (locked.empty() && installations.empty()) {
				m_Window.ShowResult(L"No Windows installation found.", describe_skipped(skipped), {}, {});
				co_await WaitForRestart();
				co_return;
			}
			continue;
		}

		if (choice.kind == ScanChoice::Kind::unlock && !locked.empty()) {
			auto volume = locked.front();
			auto key = check_recovery_key(choice.recovery_key);
			std::ranges::fill(choice.recovery_key, L'\0');
			if (key.key.empty()) {
				log(std::format(L"BitLocker: what was typed for {} is not a recovery key", volume.drive));
				m_Window.Inform(L"Unlock drive", L"That is not a BitLocker recovery key. " + key.problem, true);
				continue;
			}

			m_Window.ShowProgress(std::format(L"Unlocking {}\u2026", volume.drive));
			auto result = co_await m_BitLocker.Unlock(volume, std::move(key.key));
			if (!result.unlocked) {
				m_Window.Inform(L"Unlock drive", result.wrong_key
					? std::format(L"This recovery key does not unlock {}. Check that its ID matches, and try again.", volume.drive)
					: std::format(L"{} could not be unlocked.\n\n{}", volume.drive, result.error), true);
				continue;
			}

			locked.erase(locked.begin());
			m_Window.ShowProgress(L"Preparing: looking for Windows\u2026");
			installations = co_await m_Installations.Find();
			if (!installations.empty())
				usage = co_await m_Disks.Measure(installations.front().drive);
			status = std::format(L"{} is unlocked.", volume.drive);
			continue;
		}

		// Start waits for the locked drives: the window only offers it without one
		if (choice.kind == ScanChoice::Kind::start && (!locked.empty() || installations.empty()))
			continue;
		break;
	}

	if (choice.kind != ScanChoice::Kind::start) {
		log(L"cancelled");
		if (!installations.empty())
			save_logs(installations.at(choice.installation).drive);
		co_await m_WinPE.Reboot();
		co_return;
	}

	const auto& target = installations.at(choice.installation);
	m_Window.Hide();
	auto started = std::chrono::steady_clock::now();
	auto outcome = co_await m_Scanner.Run({ target, choice.type, definitions, installations.size() > 1 });
	auto took = std::chrono::duration_cast<std::chrono::seconds>(std::chrono::steady_clock::now() - started);
	log(std::format(L"{} scan of {} took {} s", choice.type == ScanType::full ? L"full" : L"quick", target.drive, took.count()));
	if (choice.type == ScanType::full)
		log(std::format(L"full scan calibration: {} bytes, {} files, disk {:.0f} MB/s, estimated {} min, took {} s", usage.used_bytes, usage.files,
			usage.read_megabytes_per_second, estimate_full_scan(usage.used_bytes, usage.files, usage.read_megabytes_per_second).count(), took.count()));

	co_await ShowReport(target, choice.type, outcome, took, skipped);
	save_logs(target.drive);
	co_await m_WinPE.Reboot();
}

task<void> DefenderOffline::ShowReport(const Installation& target, ScanType type, const ScanOutcome& outcome, std::chrono::seconds took, const std::vector<std::wstring>& skipped)
{
	auto report = parse_scan_log(outcome.log);
	auto files = result_files(report);
	for (const auto& file : files)
		log(std::format(L"found {} in {}: {}", file.threat, file.file.path, file.action));

	auto summary = std::format(L"{} of {} ({}), took {}.", type == ScanType::full ? L"Full scan" : L"Quick scan", target.drive, target.name, format_elapsed(took));
	if (!skipped.empty())
		summary += L"\n" + describe_skipped(skipped);
	auto note = files.empty() ? std::wstring{}
		: std::wstring{ L"Quarantined files are kept on the disk. Restore a file only if you are sure it is safe (a false positive)." };
	auto rows = files | std::views::transform([](const auto& file) { return ResultRow{ file.threat, file.file.path, file.action, file.restorable }; }) | std::ranges::to<std::vector>();
	m_Window.ShowResult(result_heading(report, outcome.exit_code), summary, std::move(rows), note);

	while (true) {
		auto action = co_await m_Window.WaitForAction();
		if (action.kind == ResultAction::Kind::restart)
			co_return;

		auto& file = files.at(action.row);
		if (!m_Window.Confirm(L"Restore file", restore_question(target, file.file.path)))
			continue;

		auto result = co_await m_Quarantine.Restore(file.file.path, file.file.local_path);
		if (!result.restored) {
			m_Window.Inform(L"Restore file", L"The file could not be restored.\n\n" + result.output, true);
			continue;
		}

		// Defender in Windows would find the file again (at the latest when it starts) and quarantine it once more
		auto exclusion = co_await m_Quarantine.Exclude(target, file.file.path);
		file.action = exclusion.products.empty() ? L"Restored" : L"Restored, excluded";
		file.restorable = false;
		m_Window.UpdateRow(action.row, { file.threat, file.file.path, file.action, false });
		m_Window.Inform(L"Restore file", describe_restored(exclusion), exclusion.products.empty() && !exclusion.error.empty());
	}
}

task<void> DefenderOffline::WaitForRestart()
{
	// a page without rows offers nothing but Restart
	while ((co_await m_Window.WaitForAction()).kind != ResultAction::Kind::restart) {
	}

	co_await m_WinPE.Reboot();
}
