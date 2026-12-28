#include "defender_offline.h"
#include "error.h"
#include "log.h"
#include "window.h"

#include <exception>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/io_context.hpp>

int main()
{
	try {
		defender_offline::log(L"defender-offline started");
		auto context = boost::asio::io_context{};
		auto window = defender_offline::Window{ context };
		auto application = defender_offline::DefenderOffline{ window };

		auto exitCode = 1;
		auto failure = std::exception_ptr{};
		boost::asio::co_spawn(context, application.Launch(), [&](std::exception_ptr ex, int code) {
			failure = ex;
			exitCode = code;
			window.Close();
		});

		// there is no context.run(): the window's message loop runs the context
		window.Run();

		// usually the application has ended by now, and closed the window. if the window went away on its own instead,
		// the application gets to finish what it is doing right now before everything is torn down
		context.restart();
		context.run();

		if (failure)
			std::rethrow_exception(failure);

		return exitCode;
	}
	catch (const std::exception& e) {
		defender_offline::log(L"stopped: " + defender_offline::describe(e));
		defender_offline::Window::ShowError(defender_offline::describe(e));
		return 1;
	}
}
