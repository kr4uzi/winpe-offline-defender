#pragma once

#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace defender_offline {
	struct DetectedFile
	{
		// as the scanned Windows names it ("C:\Users\...")
		std::wstring path;
		// the same file as seen in Windows PE, where drive letters can differ
		std::wstring local_path;
	};

	struct Detection
	{
		std::wstring id;        // "0x80008a1b"
		std::wstring name;      // "Virus:DOS/EICAR_Test_File"
		std::wstring action;    // "Quarantine", "Remove", ...: empty if the scanner took none
		bool action_failed = false;
		std::vector<DetectedFile> files;
	};

	// what the last run in msssWrapper.log says
	struct ScanReport
	{
		bool found = false;                 // false: the log has no run at all
		std::vector<Detection> threats;
		std::optional<int> threat_count;    // "Number of threats from scan: 1"
		std::wstring result;                // "0x00000000" from "Offline scan completed with ..."
	};

	// msssWrapper.log is UTF-16LE with a byte order mark; anything else is read as UTF-8
	std::wstring decode_log(std::string_view bytes);

	// the scanner's log grows with every run; only the last one (from its last "START" line) counts.
	// "Unknown" entries are files the engine could not look up without the cloud: they are no detections
	ScanReport parse_scan_log(std::string_view bytes);
}
