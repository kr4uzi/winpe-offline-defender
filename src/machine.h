#pragma once

// what the application asks of the machine it runs on. machine.cpp and friends implement it with Windows, and
// tests/fake.cpp implements the very same classes on top of a described machine
#include "task.h"
#include "worker.h"

#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <vector>

namespace defender_offline {
	struct Installation
	{
		std::wstring drive;     // "C:" as seen in Windows PE
		std::wstring name;      // "Windows 11 Pro"
		std::uint32_t build = 0;
	};

	class Installations
	{
		[[maybe_unused]] Worker& m_Worker;

	public:
		explicit Installations(Worker& worker) : m_Worker{ worker } {}

		// every fixed drive with a Windows on it, in drive letter order
		task<std::vector<Installation>> Find();
	};

	// a fixed volume encrypted with BitLocker that Windows PE cannot read: from here, the TPM does not hand out its key
	struct LockedVolume
	{
		std::wstring drive;     // "C:", or the volume's device name if it has no letter
		std::wstring device;    // \\?\Volume{...}\, how WMI names it
		// the first 8 characters of each recovery key's ID, as Windows' own recovery screen shows them. empty if the
		// volume has no recovery key (a numerical password protector)
		std::vector<std::wstring> key_ids;
	};

	struct UnlockResult
	{
		bool unlocked = false;
		bool wrong_key = false;     // BitLocker refused this key (rather than failing for another reason)
		std::wstring error;
	};

	class BitLocker
	{
		[[maybe_unused]] Worker& m_Worker;

	public:
		explicit BitLocker(Worker& worker) : m_Worker{ worker } {}

		// the locked ones of all fixed volumes, through BitLocker's WMI provider (Win32_EncryptableVolume). logs every
		// encrypted volume's state. nothing if BitLocker or WMI is not there
		task<std::vector<LockedVolume>> FindLocked();

		// recovery_key is "123456-123456-...", 8 groups (see normalize_recovery_key). it is never logged
		task<UnlockResult> Unlock(LockedVolume volume, std::wstring recovery_key);
	};

	struct DiskUsage
	{
		std::uint64_t used_bytes = 0;           // on all fixed drives: a full scan reads them all
		std::uint64_t files = 0;                // on the same drives (NTFS only); 0 if unknown
		double read_megabytes_per_second = 0;   // sequential, of the drive given; 0 if unknown
	};

	class Disks
	{
		[[maybe_unused]] Worker& m_Worker;

	public:
		explicit Disks(Worker& worker) : m_Worker{ worker } {}

		task<DiskUsage> Measure(std::wstring drive);
	};

	struct DefinitionSet
	{
		std::filesystem::path package_directory;    // given to the scanner as -sigPath
		std::filesystem::path unpacked_directory;   // what the hook gives it instead of the package
		std::wstring version;                       // "1.467.130.0", empty if unknown
		std::wstring date;                          // "2026-12-22", empty if unknown
	};

	class Definitions
	{
		[[maybe_unused]] Worker& m_Worker;

	public:
		explicit Definitions(Worker& worker) : m_Worker{ worker } {}

		// nothing if the image has none: the scanner then uses those of the Windows it scans
		task<std::optional<DefinitionSet>> Prepare();
	};

	enum class ScanType { quick, full };

	struct ScanRequest
	{
		Installation target;
		ScanType type = ScanType::quick;
		std::optional<DefinitionSet> definitions;
		// with several Windows the scanner would pick one itself: name ours
		bool name_target = false;
	};

	struct ScanOutcome
	{
		std::uint32_t exit_code = 0;
		// msssWrapper.log as it is on disk (its end, if it is huge)
		std::string log;
	};

	class Scanner
	{
		[[maybe_unused]] Worker& m_Worker;

	public:
		explicit Scanner(Worker& worker) : m_Worker{ worker } {}

		// shows Microsoft's scan console until the scan is over
		task<ScanOutcome> Run(ScanRequest request);
	};

	struct RestoreResult
	{
		bool restored = false;
		std::wstring output;    // what MpCmdRun said
	};

	struct ExclusionResult
	{
		// the antivirus products of that Windows which got the exclusion: "Microsoft Defender", "Microsoft Security
		// Essentials". empty if there is none, or on an error
		std::vector<std::wstring> products;
		// whether the next logon of an administrator opens the list of exclusions, where it can be removed
		bool reminder = false;
		std::wstring error;
	};

	class Quarantine
	{
		[[maybe_unused]] Worker& m_Worker;

	public:
		explicit Quarantine(Worker& worker) : m_Worker{ worker } {}

		// path is the file as the scanned Windows names it, local_path where it is now in Windows PE
		task<RestoreResult> Restore(std::wstring path, std::wstring local_path);

		// Defender in the scanned Windows would quarantine a restored file again. this excludes exactly that file
		// (path as that Windows names it), the way Add-MpPreference -ExclusionPath does: Windows Security lists it
		// under Exclusions, where it can be removed again; the next administrator logon opens that list. Windows 7 gets
		// it only from Microsoft Security Essentials (its Windows Defender finds spyware only)
		task<ExclusionResult> Exclude(Installation target, std::wstring path);
	};
}
