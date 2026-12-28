#include "log.h"
#include "machine.h"
#include "win32.h"

#include <chrono>
#include <format>
#include <limits>
#include <vector>
#include <winioctl.h>

using namespace defender_offline;

namespace {
	// sequential reads straight from the volume, past every cache: at most 512 MB or 2 seconds
	double measure_read_speed(const std::wstring& drive)
	{
		auto volume = Handle{ CreateFileW((L"\\\\.\\" + drive).c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, FILE_FLAG_NO_BUFFERING | FILE_FLAG_SEQUENTIAL_SCAN, nullptr) };
		if (volume.get() == INVALID_HANDLE_VALUE) {
			volume.release();
			return 0;
		}

		// unbuffered reads need a sector aligned buffer: VirtualAlloc gives a page aligned one
		constexpr auto chunk = DWORD{ 4 << 20 };
		auto release = [](void* memory) { VirtualFree(memory, 0, MEM_RELEASE); };
		auto buffer = std::unique_ptr<void, decltype(release)>{ VirtualAlloc(nullptr, chunk, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE), release };
		if (!buffer)
			return 0;

		auto start = std::chrono::steady_clock::now();
		auto total = std::uint64_t{ 0 };
		auto seconds = 0.0;
		auto read = DWORD{ 0 };
		while (total < (512ull << 20) && ReadFile(volume.get(), buffer.get(), chunk, &read, nullptr) && read) {
			total += read;
			seconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count();
			if (seconds > 2.0)
				break;
		}

		return seconds > 0 ? static_cast<double>(total) / (1024.0 * 1024.0) / seconds : 0;
	}
}

namespace {
	// the files of an NTFS volume, counted from its master file table: FSCTL_ENUM_USN_DATA lists every record
	// without walking the folders, about a second per million files. 0 if the volume is not NTFS
	std::uint64_t count_files(const std::wstring& drive)
	{
		auto volume = Handle{ CreateFileW((L"\\\\.\\" + drive).c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr) };
		if (volume.get() == INVALID_HANDLE_VALUE) {
			volume.release();
			return 0;
		}

		// MFT_ENUM_DATA and USN_RECORD are the version 0 and 2 layouts (MFT_ENUM_DATA_V0, USN_RECORD_V2)
		auto request = MFT_ENUM_DATA{};
		request.HighUsn = std::numeric_limits<USN>::max();
		auto buffer = std::vector<std::byte>(1 << 20);
		auto files = std::uint64_t{ 0 };
		auto returned = DWORD{ 0 };
		while (DeviceIoControl(volume.get(), FSCTL_ENUM_USN_DATA, &request, sizeof(request), buffer.data(), static_cast<DWORD>(buffer.size()), &returned, nullptr)) {
			if (returned <= sizeof(USN))
				break;

			// the reply: where the next call starts, then records of varying length
			request.StartFileReferenceNumber = *reinterpret_cast<const DWORDLONG*>(buffer.data());
			for (auto offset = sizeof(USN); offset + sizeof(USN_RECORD) <= returned;) {
				auto record = reinterpret_cast<const USN_RECORD*>(buffer.data() + offset);
				if (!record->RecordLength)
					break;
				if (!(record->FileAttributes & FILE_ATTRIBUTE_DIRECTORY))
					files++;
				offset += record->RecordLength;
			}
		}

		if (files)
			return files;

		// no enumeration (ERROR_HANDLE_EOF ends a successful one): the size of the master file table is an upper bound
		// for files and folders together
		auto error = GetLastError();
		auto data = NTFS_VOLUME_DATA_BUFFER{};
		if (DeviceIoControl(volume.get(), FSCTL_GET_NTFS_VOLUME_DATA, nullptr, 0, &data, sizeof(data), &returned, nullptr) && data.BytesPerFileRecordSegment) {
			log(std::format(L"{}: no file list (error {}), counting the master file table instead", drive, error));
			return static_cast<std::uint64_t>(data.MftValidDataLength.QuadPart) / data.BytesPerFileRecordSegment;
		}

		return 0;
	}
}

task<DiskUsage> Disks::Measure(std::wstring drive)
{
	co_return co_await m_Worker.Run([&] {
		auto usage = DiskUsage{};
		auto systemDrive = system_directory().root_name().wstring();
		for (auto letter = L'C'; letter <= L'Z'; letter++) {
			auto root = std::wstring{ letter, L':', L'\\' };
			auto total = ULARGE_INTEGER{};
			auto free = ULARGE_INTEGER{};
			if (root.substr(0, 2) == systemDrive || GetDriveTypeW(root.c_str()) != DRIVE_FIXED || !GetDiskFreeSpaceExW(root.c_str(), nullptr, &total, &free))
				continue;

			usage.used_bytes += total.QuadPart - free.QuadPart;
			auto started = std::chrono::steady_clock::now();
			auto files = ::count_files(root.substr(0, 2));
			usage.files += files;
			log(std::format(L"{} {} files, counted in {} ms", root.substr(0, 2), files,
				std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - started).count()));
		}

		usage.read_megabytes_per_second = ::measure_read_speed(drive);
		log(std::format(L"{:.1f} GB in use, {} files, {} reads {:.0f} MB/s", static_cast<double>(usage.used_bytes) / (1 << 30), usage.files, drive, usage.read_megabytes_per_second));
		return usage;
	});
}
