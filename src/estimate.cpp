#include "estimate.h"

#include <algorithm>
#include <cmath>
#include <format>

using namespace defender_offline;

std::chrono::minutes defender_offline::estimate_full_scan(std::uint64_t used_bytes, std::uint64_t files, double read_megabytes_per_second)
{
	auto rate = engine_megabytes_per_second;
	if (read_megabytes_per_second > 0)
		rate = std::min(rate, read_megabytes_per_second * disk_share);

	auto seconds = static_cast<double>(used_bytes) / (1024.0 * 1024.0) / rate + static_cast<double>(files) * file_milliseconds / 1000.0;
	return std::chrono::minutes{ static_cast<long long>(std::ceil(seconds / 60.0)) };
}

std::wstring defender_offline::format_estimate(std::chrono::minutes duration)
{
	auto minutes = duration.count();
	if (minutes < 60) {
		// 5 minute steps
		minutes = std::max<long long>(5, (minutes + 4) / 5 * 5);
		return std::format(L"about {} min", minutes);
	}

	// 10 minute steps
	minutes = (minutes + 9) / 10 * 10;
	return minutes % 60 ? std::format(L"about {} h {:02} min", minutes / 60, minutes % 60) : std::format(L"about {} h", minutes / 60);
}

std::wstring defender_offline::format_elapsed(std::chrono::seconds duration)
{
	auto minutes = (duration.count() + 30) / 60;
	if (minutes < 1)
		return L"under a minute";
	if (minutes < 60)
		return std::format(L"{} min", minutes);

	return std::format(L"{} h {:02} min", minutes / 60, minutes % 60);
}
