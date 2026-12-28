#pragma once

#include <string>
#include <string_view>

namespace defender_offline {
	// one line in X:\Windows\Temp\defender-offline.log. never throws: a log that cannot be written is no reason to stop
	void log(const std::wstring_view& line);

	// copies our log and the hook's into the scanner's log folder on the scanned Windows ("C:"), next to its own
	// msssWrapper.log, so they survive the restart
	void save_logs(const std::wstring& drive);
}
