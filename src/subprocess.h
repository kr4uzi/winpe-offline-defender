#pragma once

#include "task.h"

#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

namespace defender_offline {
	// one command line argument, quoted the way the C runtime of the child splits it again
	std::wstring quote(const std::wstring_view& argument);
	std::wstring command_line(const std::filesystem::path& executable, const std::vector<std::wstring>& arguments);

	// runs a hidden console tool and waits for it without blocking. throws if it fails, the output is discarded
	task<void> run_process(std::filesystem::path executable, std::vector<std::wstring> arguments);

	struct ProcessOutput
	{
		std::uint32_t exit_code = 0;
		// stdout and stderr together, as the tool wrote them (console code page)
		std::string text;
	};

	// runs a hidden console tool to its end and returns what it printed. this blocks: call it on the Worker
	ProcessOutput run_and_capture(const std::filesystem::path& executable, const std::vector<std::wstring>& arguments);
}
