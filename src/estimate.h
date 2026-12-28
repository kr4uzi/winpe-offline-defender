#pragma once

#include <chrono>
#include <cstdint>
#include <string>

namespace defender_offline {
	// A full scan opens every file and reads what the engine needs of it. Its duration has two parts:
	//   - per file (opening it, the engine's checks of its type and name, CPU bound): file_milliseconds each
	//   - per byte: the slower of the engine (engine_megabytes_per_second) and the disk. A sequential read test
	//     overstates what a scan of many files gets from the disk, hence disk_share
	// The constants are first guesses. Every full scan writes its numbers and duration into defender-offline.log
	// ("full scan calibration"), on the scanned disk, to calibrate them against.
	inline constexpr double file_milliseconds = 2.5;
	inline constexpr double disk_share = 0.35;
	inline constexpr double engine_megabytes_per_second = 200.0;

	// files and read_megabytes_per_second are 0 if they could not be measured
	std::chrono::minutes estimate_full_scan(std::uint64_t used_bytes, std::uint64_t files, double read_megabytes_per_second);

	// "about 25 min", "about 1 h 20 min": rounded up, because a scan that takes longer than promised annoys more
	std::wstring format_estimate(std::chrono::minutes duration);

	// "under a minute", "4 min", "1 h 05 min"
	std::wstring format_elapsed(std::chrono::seconds duration);
}
