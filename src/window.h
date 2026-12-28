#pragma once

#include "machine.h"
#include "task.h"

#include <chrono>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>
#include <boost/asio/io_context.hpp>

namespace defender_offline {
	struct ScanQuestion
	{
		// one entry per Windows ("Windows 11 Pro, build 26300 (C:)"): more than one shows a list to pick from
		std::vector<std::wstring> installations;
		std::wstring definitions;
		std::wstring quick_details;
		std::wstring full_details;
		// the quick scan starts by itself after this long, unless someone touches the keyboard or mouse first. zero:
		// it waits for the person
		std::chrono::seconds countdown{ 30 };
		// where the countdown would be, without one
		std::wstring status;

		// a drive locked by BitLocker, asked about before anything else: its recovery key, or to go on without it.
		// the scan choice and Start wait until it is answered
		struct Locked
		{
			std::wstring heading;   // "C: is encrypted with BitLocker and locked."
			std::wstring details;   // the key ID, where to find the key
		};
		std::optional<Locked> locked;
	};

	struct ScanChoice
	{
		enum class Kind { cancel, start, unlock, skip };
		Kind kind = Kind::cancel;
		ScanType type = ScanType::quick;
		std::size_t installation = 0;
		// unlock: what was typed in, as it was typed
		std::wstring recovery_key;
	};

	struct ResultRow
	{
		std::wstring threat;
		std::wstring file;
		std::wstring action;
		bool restorable = false;
	};

	struct ResultAction
	{
		enum class Kind { restart, restore };
		Kind kind = Kind::restart;
		std::size_t row = 0;
	};

	// the program's one window. it has two pages: the question before the scan, and the result (or a message)
	class Window
	{
		struct Impl;
		std::unique_ptr<Impl> m_Impl;

	public:
		explicit Window(boost::asio::io_context& context);
		~Window();

		// the message loop. it also runs the asio context, so the coroutines run on the thread that owns the window
		void Run();
		void Close();

		// the question page, disabled, with this text where the countdown will be
		void ShowProgress(const std::wstring_view& text);
		task<ScanChoice> AskScan(ScanQuestion question);

		// out of the way of Microsoft's scan console
		void Hide();

		// the result page. without rows it is just a message with a Restart button
		void ShowResult(const std::wstring_view& heading, const std::wstring_view& summary, std::vector<ResultRow> rows, const std::wstring_view& note);
		void UpdateRow(std::size_t row, ResultRow content);
		// Restart (also the close box) or Restore for the selected row
		task<ResultAction> WaitForAction();

		// modal message boxes on top of the window
		bool Confirm(const std::wstring_view& title, const std::wstring_view& question);
		void Inform(const std::wstring_view& title, const std::wstring_view& text, bool error);

		static void ShowError(const std::wstring_view& message);
	};
}
