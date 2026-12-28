#pragma once

#include <boost/asio/awaitable.hpp>

namespace defender_offline {
	template<typename T>
	using task = boost::asio::awaitable<T>;
}
