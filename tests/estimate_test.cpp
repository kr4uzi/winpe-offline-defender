#include "check.h"
#include "estimate.h"

using namespace defender_offline;
using namespace std::chrono_literals;

namespace {
	constexpr auto gigabyte = std::uint64_t{ 1 } << 30;

	void a_fast_disk_is_limited_by_the_engine()
	{
		// 37 GB at 200 MB/s
		CHECK(estimate_full_scan(37 * gigabyte, 0, 1706) == 4min);
		CHECK(estimate_full_scan(37 * gigabyte, 0, 0) == 4min);
	}

	void a_slow_disk_is_limited_by_itself()
	{
		// 37 GB at a third of 100 MB/s
		CHECK(estimate_full_scan(37 * gigabyte, 0, 100) == 19min);
		CHECK(estimate_full_scan(500 * gigabyte, 0, 150) == 163min);
	}

	void every_file_takes_its_time()
	{
		CHECK(estimate_full_scan(0, 1'000'000, 0) == 42min);
		// the Windows 11 VM of the first full scan: 900,000 files
		CHECK(estimate_full_scan(37 * gigabyte, 900'000, 1422) == 41min);
	}

	void estimates_are_rounded_up()
	{
		CHECK(format_estimate(0min) == L"about 5 min");
		CHECK(format_estimate(6min) == L"about 10 min");
		CHECK(format_estimate(19min) == L"about 20 min");
		CHECK(format_estimate(60min) == L"about 1 h");
		CHECK(format_estimate(163min) == L"about 2 h 50 min");
	}

	void elapsed_times_read_naturally()
	{
		CHECK(format_elapsed(20s) == L"under a minute");
		CHECK(format_elapsed(292s) == L"5 min");
		CHECK(format_elapsed(3900s) == L"1 h 05 min");
	}
}

int main()
{
	return test::run({
		{ "a_fast_disk_is_limited_by_the_engine", a_fast_disk_is_limited_by_the_engine },
		{ "a_slow_disk_is_limited_by_itself", a_slow_disk_is_limited_by_itself },
		{ "every_file_takes_its_time", every_file_takes_its_time },
		{ "estimates_are_rounded_up", estimates_are_rounded_up },
		{ "elapsed_times_read_naturally", elapsed_times_read_naturally },
	});
}
