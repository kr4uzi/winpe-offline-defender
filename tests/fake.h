#pragma once

#include "machine.h"
#include "window.h"

#include <deque>
#include <optional>
#include <string>
#include <utility>
#include <vector>

// the tests do not mock anything: they link the real defender_offline.cpp against fake.cpp instead of the Windows
// code. fake.cpp implements the very same classes (Window, WinPE, Installations, ...) on top of this description of
// a machine, and writes down what the application did with it
namespace defender_offline {
	struct FakeMachine
	{
		// what the machine looks like
		std::vector<Installation> installations{ { L"C:", L"Windows 11 Pro", 26300 } };
		std::optional<DefinitionSet> definitions = DefinitionSet{ L"X:\\DefenderOffline\\Definitions", L"X:\\DefenderOffline\\Definitions\\unpacked", L"1.467.130.0", L"2026-12-22" };
		DiskUsage usage{ std::uint64_t{ 37 } << 30, 400000, 1706 };
		ScanOutcome outcome;
		bool restore_works = true;
		// what Quarantine::Exclude reports: the products that got the exclusion, or an error
		ExclusionResult exclusion{ { L"Microsoft Defender" }, true, {} };
		// drives locked by BitLocker, the key that unlocks them, and the Windows found on them once unlocked
		std::vector<LockedVolume> locked;
		std::wstring recovery_key = L"111111-222222-333333-444444-555555-666666-000000-123453";
		std::vector<Installation> unlocked_installations;
		// the call (as it is named in `calls`) which throws an Error
		std::optional<std::string> fail_at;

		// what the person in front of it does. no answer left: the countdown runs out (a quick scan of the first
		// Windows; with a locked drive, which stops the countdown: Cancel), Restart is clicked, a question is answered
		// with No
		std::deque<ScanChoice> choices;
		std::deque<ResultAction> actions;
		std::deque<bool> confirmations;

		// what the application did
		std::vector<std::string> calls;
		std::optional<ScanQuestion> question;
		std::vector<ScanQuestion> questions;
		std::vector<std::pair<std::wstring, std::wstring>> unlocks;    // drive, key as BitLocker got it
		std::vector<ScanRequest> scans;
		std::vector<std::pair<std::wstring, std::wstring>> restores;
		std::vector<std::pair<Installation, std::wstring>> exclusions;   // Windows, path
		std::vector<std::wstring> saved_logs;
		int reboots = 0;

		// what the window showed last
		std::wstring heading;
		std::wstring summary;
		std::wstring note;
		std::vector<ResultRow> rows;
		std::vector<std::wstring> messages;
	};

	extern FakeMachine g_Machine;
}
