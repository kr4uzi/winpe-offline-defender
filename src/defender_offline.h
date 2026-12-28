#pragma once

#include "machine.h"
#include "scan_log.h"
#include "task.h"
#include "window.h"
#include "winpe.h"
#include "worker.h"

#include <chrono>
#include <string>
#include <vector>

namespace defender_offline {

	// a found file and what can still be done with it
	struct ResultFile
	{
		std::wstring threat;
		DetectedFile file;
		std::wstring action;
		bool restorable = false;
	};

	// the texts the application shows, from what it found: nothing here talks to Windows
	std::wstring describe(const Installation& installation);
	std::wstring describe(const std::optional<DefinitionSet>& definitions);
	std::wstring describe_full_scan(const DiskUsage& usage);
	std::wstring describe_action(const Detection& detection);
	std::vector<ResultFile> result_files(const ScanReport& report);
	std::wstring result_heading(const ScanReport& report, std::uint32_t exit_code);
	// asked before a file is restored: it also gets excluded from scans in that Windows
	std::wstring restore_question(const Installation& target, const std::wstring& path);
	// what the person is told after a file was restored: whether, and where, it is now excluded from scans
	std::wstring describe_restored(const ExclusionResult& exclusion);

	// a BitLocker recovery key as typed: 48 digits, in 8 groups of 6 (dashes and spaces optional). each group is a
	// multiple of 11 below 720896, which catches most typing errors before BitLocker sees the key
	struct RecoveryKeyCheck
	{
		std::wstring key;       // "123456-123456-...": what BitLocker takes. empty if the input is not a key
		std::wstring problem;   // what is wrong with it, for the person
	};
	RecoveryKeyCheck check_recovery_key(const std::wstring_view& input);
	// the start screen's question about a locked drive
	ScanQuestion::Locked describe_locked(const LockedVolume& volume);
	// "D: was not scanned: it is locked (BitLocker)." for the drives skipped, empty if none
	std::wstring describe_skipped(const std::vector<std::wstring>& drives);

	class DefenderOffline
	{
		Window& m_Window;
		std::chrono::seconds m_Countdown;

		Worker m_Worker;
		WinPE m_WinPE;
		Installations m_Installations{ m_Worker };
		Definitions m_Definitions{ m_Worker };
		Disks m_Disks{ m_Worker };
		Scanner m_Scanner{ m_Worker };
		Quarantine m_Quarantine{ m_Worker };
		BitLocker m_BitLocker{ m_Worker };

	public:
		explicit DefenderOffline(Window& window, std::chrono::seconds countdown = std::chrono::seconds{ 30 });

		// the whole application, returns the exit code. it ends with a restart, unless the window was closed
		task<int> Launch();

	private:
		task<void> Scan();
		task<void> ShowReport(const Installation& target, ScanType type, const ScanOutcome& outcome, std::chrono::seconds took, const std::vector<std::wstring>& skipped);
		task<void> WaitForRestart();
	};
}
