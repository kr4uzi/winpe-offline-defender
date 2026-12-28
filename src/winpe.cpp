#include "winpe.h"
#include "log.h"
#include "subprocess.h"
#include "win32.h"

using namespace defender_offline;

task<void> WinPE::Init()
{
	// this key only exists in Windows PE. the scanner changes the Windows it scans: never run on a regular Windows
	auto key = HKEY{};
	if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\MiniNT", 0, KEY_READ, &key) != ERROR_SUCCESS)
		throw Error{ L"The offline scan must run in Windows PE." };

	RegCloseKey(key);

	log(L"wpeinit");
	co_await run_process(system_directory() / L"wpeinit.exe", {});
}

task<void> WinPE::Reboot()
{
	log(L"restarting");
	co_await run_process(system_directory() / L"wpeutil.exe", { L"reboot" });
}
