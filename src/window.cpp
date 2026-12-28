#include "window.h"
#include "win32.h"

#include <algorithm>
#include <array>
#include <exception>
#include <format>
#include <commctrl.h>
#include <boost/asio/as_tuple.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/asio/experimental/channel.hpp>

using namespace defender_offline;

namespace {
	constexpr auto window_class = L"DefenderOfflinePE";
	constexpr auto window_title = L"Offline virus scan";

	constexpr auto tick_timer = UINT_PTR{ 1 };
	constexpr auto countdown_timer = UINT_PTR{ 2 };

	enum Control : int
	{
		installation_list = 100,
		quick_scan,
		full_scan,
		threat_list,
		restore_button,
		restart_button,
		recovery_key,
		unlock_button,
		skip_button
	};

	// the layout is fixed, in pixels at 96 DPI
	constexpr auto client_width = 560;
	constexpr auto client_height = 342;

	void set_text(HWND control, const std::wstring_view& text)
	{
		SetWindowTextW(control, std::wstring{ text }.c_str());
	}

	void set_cell(HWND list, std::size_t row, int column, const std::wstring_view& text)
	{
		auto value = std::wstring{ text };
		auto item = LVITEMW{};
		item.iSubItem = column;
		item.pszText = value.data();
		SendMessageW(list, LVM_SETITEMTEXTW, row, reinterpret_cast<LPARAM>(&item));
	}
}

struct Window::Impl
{
	boost::asio::io_context& m_Context;
	// what the window procedure has to tell the coroutines. no buffer: an answer nobody waits for is dropped
	boost::asio::experimental::channel<void(boost::system::error_code, ScanChoice)> m_Choices;
	boost::asio::experimental::channel<void(boost::system::error_code, ResultAction)> m_Actions;
	bool m_Asking = false;
	bool m_WaitingForAction = false;
	int m_Countdown = 0;
	bool m_InTick = false;
	// the question is about a drive locked by BitLocker (ScanQuestion::locked)
	bool m_Locked = false;
	std::wstring m_LockedHeading;
	// what the status line shows without a countdown
	std::wstring m_StatusText;
	// the control with the keyboard focus when the window last lost activation (to a message box, say)
	HWND m_Focus = nullptr;
	std::vector<bool> m_Restorable;

	HWND m_Window = nullptr;

	// the question page
	HWND m_InstallationLabel = nullptr;
	HWND m_Installation = nullptr;
	HWND m_Installations = nullptr;
	bool m_SeveralInstallations = false;
	HWND m_DefinitionsLabel = nullptr;
	HWND m_Definitions = nullptr;
	HWND m_Question = nullptr;
	HWND m_Quick = nullptr;
	HWND m_QuickDetails = nullptr;
	HWND m_Full = nullptr;
	HWND m_FullDetails = nullptr;
	HWND m_Status = nullptr;
	HWND m_LockedDetails = nullptr;
	HWND m_Key = nullptr;
	HWND m_Unlock = nullptr;
	HWND m_Skip = nullptr;
	HWND m_Start = nullptr;
	HWND m_Cancel = nullptr;

	// the result page
	HWND m_Heading = nullptr;
	HWND m_Summary = nullptr;
	HWND m_List = nullptr;
	HWND m_Note = nullptr;
	HWND m_Restore = nullptr;
	HWND m_Restart = nullptr;

	HFONT m_BodyFont = nullptr;
	HFONT m_BoldFont = nullptr;
	HFONT m_HeadingFont = nullptr;
	int m_Dpi = 96;

	// whatever went wrong inside the window procedure: exceptions cannot pass through Windows
	std::exception_ptr m_Exception;

	Impl(boost::asio::io_context& context)
		: m_Context{ context }, m_Choices{ context }, m_Actions{ context }
	{
		SetProcessDPIAware();
		auto controls = INITCOMMONCONTROLSEX{ sizeof(INITCOMMONCONTROLSEX), ICC_LISTVIEW_CLASSES | ICC_STANDARD_CLASSES };
		if (!InitCommonControlsEx(&controls))
			throw Error{ L"Initialize the interface controls." };

		auto definition = WNDCLASSEXW{};
		definition.cbSize = sizeof(definition);
		definition.hInstance = GetModuleHandleW(nullptr);
		definition.hCursor = LoadCursorW(nullptr, IDC_ARROW);
		definition.hIcon = LoadIconW(nullptr, IDI_SHIELD);
		definition.hbrBackground = GetSysColorBrush(COLOR_WINDOW);
		definition.lpfnWndProc = WindowProcedure;
		definition.lpszClassName = ::window_class;
		if (!RegisterClassExW(&definition))
			throw last_error(L"Register the window");

		auto screen = GetDC(nullptr);
		if (!screen)
			throw last_error(L"Read display DPI");

		m_Dpi = GetDeviceCaps(screen, LOGPIXELSY);
		ReleaseDC(nullptr, screen);

		auto style = DWORD{ WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_CLIPCHILDREN };
		auto frame = RECT{ 0, 0, Scale(::client_width), Scale(::client_height) };
		AdjustWindowRectEx(&frame, style, FALSE, WS_EX_CONTROLPARENT);
		auto workArea = RECT{};
		if (!SystemParametersInfoW(SPI_GETWORKAREA, 0, &workArea, 0))
			throw last_error(L"Read screen dimensions");

		auto width = static_cast<int>(frame.right - frame.left);
		auto height = static_cast<int>(frame.bottom - frame.top);
		auto left = workArea.left + (workArea.right - workArea.left - width) / 2;
		auto top = workArea.top + (workArea.bottom - workArea.top - height) / 2;

		// the controls are created while this call handles WM_CREATE
		if (!CreateWindowExW(WS_EX_CONTROLPARENT, ::window_class, ::window_title, style, left, top, width, height, nullptr, nullptr, GetModuleHandleW(nullptr), this)) {
			if (m_Exception)
				std::rethrow_exception(m_Exception);

			throw last_error(L"Create the window");
		}
	}

	~Impl()
	{
		if (m_Window)
			DestroyWindow(m_Window);

		for (auto font : { m_BodyFont, m_BoldFont, m_HeadingFont }) {
			if (font)
				DeleteObject(font);
		}
	}

	[[noreturn]] void ThrowClosed() const
	{
		if (m_Exception)
			std::rethrow_exception(m_Exception);

		throw Error{ L"The window was closed." };
	}

	void ShowPage(bool question)
	{
		for (auto control : { m_InstallationLabel, m_DefinitionsLabel, m_Definitions, m_Question, m_Status, m_Start, m_Cancel })
			ShowWindow(control, question ? SW_SHOW : SW_HIDE);
		// a locked drive is asked about where the scan choice will be
		for (auto control : { m_Quick, m_QuickDetails, m_Full, m_FullDetails })
			ShowWindow(control, question && !m_Locked ? SW_SHOW : SW_HIDE);
		for (auto control : { m_LockedDetails, m_Key, m_Unlock, m_Skip })
			ShowWindow(control, question && m_Locked ? SW_SHOW : SW_HIDE);
		ShowWindow(m_Installation, question && !m_SeveralInstallations ? SW_SHOW : SW_HIDE);
		ShowWindow(m_Installations, question && m_SeveralInstallations ? SW_SHOW : SW_HIDE);

		for (auto control : { m_Heading, m_Summary, m_List, m_Note, m_Restore, m_Restart })
			ShowWindow(control, question ? SW_HIDE : SW_SHOW);

		if (!IsWindowVisible(m_Window)) {
			ShowWindow(m_Window, SW_SHOW);
			SetForegroundWindow(m_Window);
		}
	}

	void EnableQuestion(bool enable)
	{
		for (auto control : { m_Installations, m_Quick, m_Full, m_Key, m_Unlock, m_Skip, m_Cancel })
			EnableWindow(control, enable);
		// Start waits until the locked drive is unlocked or left out
		EnableWindow(m_Start, enable && !m_Locked);
		EnableMenuItem(GetSystemMenu(m_Window, FALSE), SC_CLOSE, MF_BYCOMMAND | (enable ? MF_ENABLED : MF_GRAYED));
	}

	void ShowCountdown()
	{
		::set_text(m_Status, m_Countdown > 0 ? std::format(L"Quick scan starts automatically in {} s.", m_Countdown) : m_StatusText);
	}

	void StopCountdown()
	{
		if (m_Countdown <= 0)
			return;

		m_Countdown = 0;
		KillTimer(m_Window, ::countdown_timer);
		ShowCountdown();
	}

	void Answer(ScanChoice::Kind kind, bool forceQuick = false)
	{
		if (!m_Asking)
			return;
		if (m_Locked && kind == ScanChoice::Kind::start)
			return;

		StopCountdown();
		auto choice = ScanChoice{};
		choice.kind = kind;
		if (kind == ScanChoice::Kind::unlock) {
			auto length = GetWindowTextLengthW(m_Key);
			choice.recovery_key.resize(static_cast<std::size_t>(length) + 1);
			choice.recovery_key.resize(static_cast<std::size_t>(GetWindowTextW(m_Key, choice.recovery_key.data(), length + 1)));
		}
		choice.type = !forceQuick && SendMessageW(m_Full, BM_GETCHECK, 0, 0) == BST_CHECKED ? ScanType::full : ScanType::quick;
		if (m_SeveralInstallations) {
			auto selected = SendMessageW(m_Installations, CB_GETCURSEL, 0, 0);
			choice.installation = selected == CB_ERR ? 0 : static_cast<std::size_t>(selected);
		}

		m_Choices.try_send(boost::system::error_code{}, choice);
	}

	void Act(ResultAction::Kind kind)
	{
		if (!m_WaitingForAction)
			return;

		auto action = ResultAction{ kind };
		if (kind == ResultAction::Kind::restore) {
			auto selected = ListView_GetNextItem(m_List, -1, LVNI_SELECTED);
			if (selected < 0 || static_cast<std::size_t>(selected) >= m_Restorable.size() || !m_Restorable[selected])
				return;
			action.row = static_cast<std::size_t>(selected);
		}

		m_Actions.try_send(boost::system::error_code{}, action);
	}

	void UpdateRestoreButton()
	{
		auto selected = ListView_GetNextItem(m_List, -1, LVNI_SELECTED);
		auto enable = selected >= 0 && static_cast<std::size_t>(selected) < m_Restorable.size() && m_Restorable[selected];
		// a disabled control keeps nothing: the focus would be gone, and with it the keyboard
		if (!enable && GetFocus() == m_Restore)
			SetFocus(m_Restart);
		EnableWindow(m_Restore, enable);
	}

	// what the enter key means on the page that is showing
	int DefaultButton() const
	{
		if (m_Locked && IsWindowVisible(m_Unlock))
			return ::unlock_button;
		return m_Asking || IsWindowVisible(m_Start) ? IDOK : ::restart_button;
	}

	void RestoreFocus()
	{
		if (m_Focus && IsChild(m_Window, m_Focus) && IsWindowVisible(m_Focus) && IsWindowEnabled(m_Focus))
			SetFocus(m_Focus);
		else
			SetFocus(GetDlgItem(m_Window, DefaultButton()));
	}

	int Scale(int value) const
	{
		return MulDiv(value, m_Dpi, 96);
	}

private:
	HWND CreateControl(const wchar_t* kind, const wchar_t* text, DWORD style, int x, int y, int width, int height, HFONT font, int id = 0)
	{
		auto control = CreateWindowExW(0, kind, text, WS_CHILD | style, Scale(x), Scale(y), Scale(width), Scale(height), m_Window, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), GetModuleHandleW(nullptr), nullptr);
		if (!control)
			throw last_error(L"Create an interface control");

		SendMessageW(control, WM_SETFONT, reinterpret_cast<WPARAM>(font), FALSE);
		return control;
	}

	void CreateFonts()
	{
		auto create = [&](const wchar_t* face, int points, int weight) {
			auto font = CreateFontW(-MulDiv(points, m_Dpi, 72), 0, 0, 0, weight, FALSE, FALSE, FALSE, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH, face);
			if (!font)
				throw last_error(L"Create the interface font");

			return font;
		};

		// WinRE has Segoe UI only as Light, Semilight and Bold: asking for the regular one gets an italic substitute
		m_BodyFont = create(L"Segoe UI Semilight", 10, FW_NORMAL);
		m_BoldFont = create(L"Segoe UI", 10, FW_BOLD);
		m_HeadingFont = create(L"Segoe UI", 13, FW_BOLD);
	}

	void CreateControls()
	{
		CreateFonts();

		m_InstallationLabel = CreateControl(L"STATIC", L"Windows installation:", SS_NOPREFIX, 20, 20, 150, 20, m_BodyFont);
		m_Installation = CreateControl(L"STATIC", L"", SS_NOPREFIX | SS_ENDELLIPSIS, 175, 20, 365, 20, m_BodyFont);
		m_Installations = CreateControl(WC_COMBOBOXW, L"", CBS_DROPDOWNLIST | WS_VSCROLL | WS_TABSTOP | WS_GROUP, 175, 16, 365, 200, m_BodyFont, ::installation_list);
		m_DefinitionsLabel = CreateControl(L"STATIC", L"Definitions:", SS_NOPREFIX, 20, 46, 150, 20, m_BodyFont);
		m_Definitions = CreateControl(L"STATIC", L"", SS_NOPREFIX | SS_ENDELLIPSIS, 175, 46, 365, 20, m_BodyFont);
		m_Question = CreateControl(L"STATIC", L"Which scan should be run?", SS_NOPREFIX, 20, 84, 520, 20, m_BoldFont);
		m_Quick = CreateControl(L"BUTTON", L"&Quick scan", BS_AUTORADIOBUTTON | WS_GROUP | WS_TABSTOP, 28, 112, 500, 22, m_BodyFont, ::quick_scan);
		m_QuickDetails = CreateControl(L"STATIC", L"", SS_NOPREFIX, 48, 136, 490, 36, m_BodyFont);
		m_Full = CreateControl(L"BUTTON", L"&Full scan", BS_AUTORADIOBUTTON, 28, 180, 500, 22, m_BodyFont, ::full_scan);
		m_FullDetails = CreateControl(L"STATIC", L"", SS_NOPREFIX, 48, 204, 490, 36, m_BodyFont);
		m_LockedDetails = CreateControl(L"STATIC", L"", SS_NOPREFIX, 20, 110, 520, 72, m_BodyFont);
		m_Key = CreateControl(L"EDIT", L"", WS_BORDER | ES_AUTOHSCROLL | WS_TABSTOP | WS_GROUP, 20, 192, 390, 26, m_BodyFont, ::recovery_key);
		SendMessageW(m_Key, EM_LIMITTEXT, 80, 0);
		m_Unlock = CreateControl(L"BUTTON", L"&Unlock", BS_PUSHBUTTON | WS_TABSTOP, 420, 190, 120, 30, m_BodyFont, ::unlock_button);
		m_Status = CreateControl(L"STATIC", L"", SS_NOPREFIX, 20, 256, 520, 20, m_BodyFont);
		m_Skip = CreateControl(L"BUTTON", L"Scan &without this drive", BS_PUSHBUTTON | WS_TABSTOP | WS_GROUP, 20, 296, 200, 30, m_BodyFont, ::skip_button);
		m_Start = CreateControl(L"BUTTON", L"Start scan", BS_DEFPUSHBUTTON | WS_TABSTOP | WS_GROUP, 290, 296, 120, 30, m_BodyFont, IDOK);
		m_Cancel = CreateControl(L"BUTTON", L"Cancel", BS_PUSHBUTTON | WS_TABSTOP, 420, 296, 120, 30, m_BodyFont, IDCANCEL);
		SendMessageW(m_Quick, BM_SETCHECK, BST_CHECKED, 0);

		m_Heading = CreateControl(L"STATIC", L"", SS_NOPREFIX, 20, 16, 520, 26, m_HeadingFont);
		// two lines: the second names the drives left out (BitLocker)
		m_Summary = CreateControl(L"STATIC", L"", SS_NOPREFIX, 20, 46, 520, 38, m_BodyFont);
		m_List = CreateControl(WC_LISTVIEWW, L"", WS_TABSTOP | WS_BORDER | WS_GROUP | LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS | LVS_NOSORTHEADER, 20, 88, 520, 156, m_BodyFont, ::threat_list);
		ListView_SetExtendedListViewStyle(m_List, LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER | LVS_EX_LABELTIP);
		auto columns = std::array{ std::pair{ L"Threat", 160 }, std::pair{ L"File", 235 }, std::pair{ L"Action", 120 } };
		for (auto index = std::size_t{ 0 }; index < columns.size(); index++) {
			auto title = std::wstring{ columns[index].first };
			auto column = LVCOLUMNW{};
			column.mask = LVCF_TEXT | LVCF_WIDTH;
			column.pszText = title.data();
			column.cx = Scale(columns[index].second);
			if (ListView_InsertColumn(m_List, static_cast<int>(index), &column) == -1)
				throw Error{ L"Create the result columns." };
		}
		m_Note = CreateControl(L"STATIC", L"", SS_NOPREFIX, 20, 252, 520, 36, m_BodyFont);
		m_Restore = CreateControl(L"BUTTON", L"&Restore file...", BS_PUSHBUTTON | WS_TABSTOP | WS_GROUP, 20, 296, 140, 30, m_BodyFont, ::restore_button);
		m_Restart = CreateControl(L"BUTTON", L"Restart", BS_DEFPUSHBUTTON | WS_TABSTOP, 420, 296, 120, 30, m_BodyFont, ::restart_button);

		// see Tick
		if (!SetTimer(m_Window, ::tick_timer, 15, nullptr))
			throw last_error(L"Start the interface timer");
	}

	// every 15ms. the window owns the thread's loop (GetMessage), so asio does not get to run its own: instead, each
	// tick runs whatever became ready since the last one. this is where the coroutines continue. a message box that
	// a coroutine shows runs a loop of its own, which ticks too: that must not run the coroutines a second time
	void Tick()
	{
		if (m_InTick)
			return;

		m_InTick = true;
		m_Context.restart();
		m_Context.poll();
		m_InTick = false;
	}

	LRESULT HandleMessage(UINT message, WPARAM wParam, LPARAM lParam)
	{
		switch (message) {
		case WM_CREATE:
			CreateControls();
			return 0;
		case WM_ACTIVATE:
			// as a dialog does: the focus comes back to where it was, or to the default button
			if (LOWORD(wParam) == WA_INACTIVE)
				m_Focus = GetFocus();
			else
				RestoreFocus();
			return 0;
		case DM_GETDEFID:
			// asked by IsDialogMessage (enter) and by the buttons (which one looks like the default)
			return MAKELRESULT(DefaultButton(), DC_HASDEFID);
		case WM_TIMER:
			if (wParam == ::tick_timer)
				Tick();
			else if (wParam == ::countdown_timer && m_Countdown > 0) {
				m_Countdown--;
				ShowCountdown();
				if (m_Countdown == 0)
					Answer(ScanChoice::Kind::start, true);
			}
			return 0;
		case WM_CTLCOLORSTATIC:
		case WM_CTLCOLORBTN:
			SetBkMode(reinterpret_cast<HDC>(wParam), TRANSPARENT);
			return reinterpret_cast<LRESULT>(GetSysColorBrush(COLOR_WINDOW));
		case WM_COMMAND:
			switch (LOWORD(wParam)) {
			case IDOK:
				// the enter key: the default button of the page that is showing
				if (m_Asking)
					Answer(m_Locked ? ScanChoice::Kind::unlock : ScanChoice::Kind::start);
				else
					Act(ResultAction::Kind::restart);
				return 0;
			case IDCANCEL:
				Answer(ScanChoice::Kind::cancel);
				return 0;
			case ::unlock_button:
				Answer(ScanChoice::Kind::unlock);
				return 0;
			case ::skip_button:
				Answer(ScanChoice::Kind::skip);
				return 0;
			case ::restart_button:
				Act(ResultAction::Kind::restart);
				return 0;
			case ::restore_button:
				Act(ResultAction::Kind::restore);
				return 0;
			case ::quick_scan:
			case ::full_scan:
			case ::installation_list:
				StopCountdown();
				return 0;
			}
			return 0;
		case WM_NOTIFY: {
			auto header = reinterpret_cast<const NMHDR*>(lParam);
			if (header->idFrom == ::threat_list && header->code == LVN_ITEMCHANGED)
				UpdateRestoreButton();
			return 0;
		}
		case WM_CLOSE:
			// a request, like the buttons: cancel before the scan, restart after it
			if (m_Asking)
				Answer(ScanChoice::Kind::cancel);
			else
				Act(ResultAction::Kind::restart);
			return 0;
		case WM_DESTROY:
			KillTimer(m_Window, ::tick_timer);
			KillTimer(m_Window, ::countdown_timer);
			m_Window = nullptr;
			// whoever waits for an answer learns that there will be none
			m_Choices.close();
			m_Actions.close();
			PostQuitMessage(0);
			return 0;
		}

		return DefWindowProcW(m_Window, message, wParam, lParam);
	}

	static LRESULT CALLBACK WindowProcedure(HWND window, UINT message, WPARAM wParam, LPARAM lParam) noexcept
	{
		// CreateWindowEx passes `this` along with the first message, from then on the window carries it
		auto self = reinterpret_cast<Impl*>(GetWindowLongPtrW(window, GWLP_USERDATA));
		if (message == WM_NCCREATE) {
			self = static_cast<Impl*>(reinterpret_cast<const CREATESTRUCTW*>(lParam)->lpCreateParams);
			self->m_Window = window;
			SetWindowLongPtrW(window, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(self));
		}

		if (!self || !self->m_Window)
			return DefWindowProcW(window, message, wParam, lParam);

		try {
			return self->HandleMessage(message, wParam, lParam);
		}
		catch (...) {
			self->m_Exception = std::current_exception();

			// a window that cannot be created is destroyed by CreateWindowEx itself
			if (message == WM_CREATE)
				return -1;

			DestroyWindow(window);
			return 0;
		}
	}
};

Window::Window(boost::asio::io_context& context)
	: m_Impl{ std::make_unique<Impl>(context) }
{

}

Window::~Window()
{

}

void Window::Run()
{
	// until the WM_QUIT which destroying the window posts
	auto message = MSG{};
	while (GetMessageW(&message, nullptr, 0, 0) > 0) {
		// any key or click means someone is here: from then on, they decide
		if (m_Impl->m_Countdown > 0) {
			switch (message.message) {
			case WM_KEYDOWN:
			case WM_SYSKEYDOWN:
			case WM_LBUTTONDOWN:
			case WM_RBUTTONDOWN:
			case WM_NCLBUTTONDOWN:
				m_Impl->StopCountdown();
				break;
			}
		}

		// tab, the arrow keys and enter work as in a dialog
		if (m_Impl->m_Window && IsDialogMessageW(m_Impl->m_Window, &message))
			continue;

		TranslateMessage(&message);
		DispatchMessageW(&message);
	}
}

void Window::Close()
{
	if (m_Impl->m_Window)
		DestroyWindow(m_Impl->m_Window);
}

void Window::ShowProgress(const std::wstring_view& text)
{
	if (!m_Impl->m_Window)
		m_Impl->ThrowClosed();

	m_Impl->ShowPage(true);
	m_Impl->EnableQuestion(false);
	::set_text(m_Impl->m_Status, text);
}

task<ScanChoice> Window::AskScan(ScanQuestion question)
{
	auto& impl = *m_Impl;
	if (!impl.m_Window)
		impl.ThrowClosed();

	impl.m_SeveralInstallations = question.installations.size() > 1;
	SendMessageW(impl.m_Installations, CB_RESETCONTENT, 0, 0);
	for (const auto& installation : question.installations)
		SendMessageW(impl.m_Installations, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(installation.c_str()));
	SendMessageW(impl.m_Installations, CB_SETCURSEL, 0, 0);
	::set_text(impl.m_Installation, question.installations.empty() ? std::wstring{} : question.installations.front());
	::set_text(impl.m_Definitions, question.definitions);
	::set_text(impl.m_QuickDetails, question.quick_details);
	::set_text(impl.m_FullDetails, question.full_details);
	impl.m_StatusText = question.status;

	// a key typed for this drive stays (to correct it after an error), a new drive starts empty
	auto heading = question.locked ? question.locked->heading : std::wstring{};
	if (heading != impl.m_LockedHeading)
		::set_text(impl.m_Key, L"");
	impl.m_LockedHeading = heading;
	impl.m_Locked = question.locked.has_value();
	::set_text(impl.m_Question, impl.m_Locked ? question.locked->heading : std::wstring{ L"Which scan should be run?" });
	::set_text(impl.m_LockedDetails, impl.m_Locked ? question.locked->details : std::wstring{});

	// the button that looks like the default is the one the enter key presses
	SendMessageW(impl.m_Start, BM_SETSTYLE, impl.m_Locked ? BS_PUSHBUTTON : BS_DEFPUSHBUTTON, TRUE);
	SendMessageW(impl.m_Unlock, BM_SETSTYLE, impl.m_Locked ? BS_DEFPUSHBUTTON : BS_PUSHBUTTON, TRUE);

	impl.ShowPage(true);
	impl.EnableQuestion(true);
	SetFocus(impl.m_Locked ? impl.m_Key : impl.m_Start);
	impl.m_Countdown = static_cast<int>(question.countdown.count());
	impl.ShowCountdown();
	if (impl.m_Countdown > 0 && !SetTimer(impl.m_Window, ::countdown_timer, 1000, nullptr))
		throw last_error(L"Start the countdown");

	impl.m_Asking = true;
	auto [error, choice] = co_await impl.m_Choices.async_receive(boost::asio::as_tuple(boost::asio::use_awaitable));
	if (error)
		impl.ThrowClosed();

	impl.m_Asking = false;
	impl.EnableQuestion(false);
	co_return choice;
}

void Window::Hide()
{
	if (m_Impl->m_Window)
		ShowWindow(m_Impl->m_Window, SW_HIDE);
}

void Window::ShowResult(const std::wstring_view& heading, const std::wstring_view& summary, std::vector<ResultRow> rows, const std::wstring_view& note)
{
	auto& impl = *m_Impl;
	if (!impl.m_Window)
		impl.ThrowClosed();

	::set_text(impl.m_Heading, heading);
	::set_text(impl.m_Summary, summary);
	::set_text(impl.m_Note, note);

	ListView_DeleteAllItems(impl.m_List);
	impl.m_Restorable.clear();
	for (auto index = std::size_t{ 0 }; index < rows.size(); index++) {
		auto threat = rows[index].threat;
		auto item = LVITEMW{};
		item.mask = LVIF_TEXT;
		item.iItem = static_cast<int>(index);
		item.pszText = threat.data();
		if (ListView_InsertItem(impl.m_List, &item) == -1)
			throw Error{ L"Show a result row." };
		::set_cell(impl.m_List, index, 1, rows[index].file);
		::set_cell(impl.m_List, index, 2, rows[index].action);
		impl.m_Restorable.push_back(rows[index].restorable);
	}

	impl.ShowPage(false);
	ShowWindow(impl.m_List, rows.empty() ? SW_HIDE : SW_SHOW);
	ShowWindow(impl.m_Restore, rows.empty() ? SW_HIDE : SW_SHOW);
	// the first row is selected, so tab, tab reaches a Restore button that already means something
	if (!rows.empty())
		ListView_SetItemState(impl.m_List, 0, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
	impl.UpdateRestoreButton();
	SetFocus(impl.m_Restart);
}

void Window::UpdateRow(std::size_t row, ResultRow content)
{
	auto& impl = *m_Impl;
	if (!impl.m_Window || row >= impl.m_Restorable.size())
		return;

	::set_cell(impl.m_List, row, 0, content.threat);
	::set_cell(impl.m_List, row, 1, content.file);
	::set_cell(impl.m_List, row, 2, content.action);
	impl.m_Restorable[row] = content.restorable;
	impl.UpdateRestoreButton();
}

task<ResultAction> Window::WaitForAction()
{
	auto& impl = *m_Impl;
	if (!impl.m_Window)
		impl.ThrowClosed();

	impl.m_WaitingForAction = true;
	auto [error, action] = co_await impl.m_Actions.async_receive(boost::asio::as_tuple(boost::asio::use_awaitable));
	impl.m_WaitingForAction = false;
	if (error)
		impl.ThrowClosed();

	co_return action;
}

bool Window::Confirm(const std::wstring_view& title, const std::wstring_view& question)
{
	return MessageBoxW(m_Impl->m_Window, std::wstring{ question }.c_str(), std::wstring{ title }.c_str(), MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2) == IDYES;
}

void Window::Inform(const std::wstring_view& title, const std::wstring_view& text, bool error)
{
	MessageBoxW(m_Impl->m_Window, std::wstring{ text }.c_str(), std::wstring{ title }.c_str(), MB_OK | (error ? MB_ICONERROR : MB_ICONINFORMATION));
}

void Window::ShowError(const std::wstring_view& message)
{
	// a window that was destroyed before Run may have left its WM_QUIT behind, which would dismiss the message box at once
	auto quit = MSG{};
	PeekMessageW(&quit, nullptr, WM_QUIT, WM_QUIT, PM_REMOVE);

	MessageBoxW(nullptr, std::wstring{ message }.c_str(), ::window_title, MB_OK | MB_ICONERROR);
}
