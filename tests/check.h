#pragma once

#include <exception>
#include <iostream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace test {
	inline void check(bool condition, const char* expression, const char* file, int line)
	{
		if (!condition)
			throw std::runtime_error{ std::string{ file } + ":" + std::to_string(line) + ": " + expression };
	}

	// runs every test, reports each failure and returns the exit code for ctest
	inline int run(const std::vector<std::pair<const char*, void (*)()>>& tests)
	{
		auto failed = 0;
		for (const auto& [name, test] : tests) {
			try {
				test();
				std::cout << "ok      " << name << "\n";
			}
			catch (const std::exception& e) {
				failed++;
				std::cout << "FAILED  " << name << ": " << e.what() << "\n";
			}
		}

		return failed ? 1 : 0;
	}
}

#define CHECK(expression) ::test::check(static_cast<bool>(expression), #expression, __FILE__, __LINE__)
