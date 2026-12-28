#include "fake.h"
#include "error.h"
#include "log.h"
#include "winpe.h"

using namespace defender_offline;

FakeMachine defender_offline::g_Machine;

namespace {
	void call(const std::string& name)
	{
		g_Machine.calls.push_back(name);
		if (g_Machine.fail_at == name)
			throw Error{ L"Fake failure in " + std::wstring{ name.begin(), name.end() } };
	}
}

void defender_offline::log(const std::wstring_view&)
{
}

void defender_offline::save_logs(const std::wstring& drive)
{
	g_Machine.saved_logs.push_back(drive);
}

task<void> WinPE::Init()
{
	call("init");
	co_return;
}

task<void> WinPE::Reboot()
{
	call("reboot");
	g_Machine.reboots++;
	co_return;
}

task<std::vector<Installation>> Installations::Find()
{
	call("find-windows");
	co_return g_Machine.installations;
}

task<std::vector<LockedVolume>> BitLocker::FindLocked()
{
	call("find-locked");
	co_return g_Machine.locked;
}

task<UnlockResult> BitLocker::Unlock(LockedVolume volume, std::wstring recovery_key)
{
	call("unlock");
	g_Machine.unlocks.emplace_back(volume.drive, recovery_key);
	if (recovery_key != g_Machine.recovery_key)
		co_return UnlockResult{ false, true, L"UnlockWithNumericalPassword: wrong key (0x80310027)" };

	std::erase_if(g_Machine.locked, [&](const auto& locked) { return locked.drive == volume.drive; });
	for (const auto& installation : g_Machine.unlocked_installations) {
		if (installation.drive == volume.drive)
			g_Machine.installations.push_back(installation);
	}
	co_return UnlockResult{ true, false, {} };
}

task<std::optional<DefinitionSet>> Definitions::Prepare()
{
	call("definitions");
	co_return g_Machine.definitions;
}

task<DiskUsage> Disks::Measure(std::wstring)
{
	call("measure");
	co_return g_Machine.usage;
}

task<ScanOutcome> Scanner::Run(ScanRequest request)
{
	call("scan");
	g_Machine.scans.push_back(std::move(request));
	co_return g_Machine.outcome;
}

task<RestoreResult> Quarantine::Restore(std::wstring path, std::wstring local_path)
{
	call("restore");
	g_Machine.restores.emplace_back(path, local_path);
	co_return RestoreResult{ g_Machine.restore_works, g_Machine.restore_works ? L"was restored" : L"MpCmdRun: no such item" };
}

task<ExclusionResult> Quarantine::Exclude(Installation target, std::wstring path)
{
	call("exclude");
	g_Machine.exclusions.emplace_back(target, path);
	co_return g_Machine.exclusion;
}

struct Window::Impl
{
};

Window::Window(boost::asio::io_context&)
	: m_Impl{ std::make_unique<Impl>() }
{

}

Window::~Window()
{

}

void Window::Run()
{
}

void Window::Close()
{
}

void Window::ShowProgress(const std::wstring_view&)
{
}

task<ScanChoice> Window::AskScan(ScanQuestion question)
{
	call("ask");
	g_Machine.questions.push_back(question);
	g_Machine.question = std::move(question);
	if (g_Machine.choices.empty())
		co_return ScanChoice{ g_Machine.question->locked ? ScanChoice::Kind::cancel : ScanChoice::Kind::start, ScanType::quick, 0, {} };

	auto choice = g_Machine.choices.front();
	g_Machine.choices.pop_front();
	co_return choice;
}

void Window::Hide()
{
}

void Window::ShowResult(const std::wstring_view& heading, const std::wstring_view& summary, std::vector<ResultRow> rows, const std::wstring_view& note)
{
	g_Machine.heading = heading;
	g_Machine.summary = summary;
	g_Machine.note = note;
	g_Machine.rows = std::move(rows);
}

void Window::UpdateRow(std::size_t row, ResultRow content)
{
	g_Machine.rows.at(row) = std::move(content);
}

task<ResultAction> Window::WaitForAction()
{
	if (g_Machine.actions.empty())
		co_return ResultAction{};

	auto action = g_Machine.actions.front();
	g_Machine.actions.pop_front();
	co_return action;
}

bool Window::Confirm(const std::wstring_view&, const std::wstring_view& question)
{
	g_Machine.messages.emplace_back(question);
	if (g_Machine.confirmations.empty())
		return false;

	auto answer = g_Machine.confirmations.front();
	g_Machine.confirmations.pop_front();
	return answer;
}

void Window::Inform(const std::wstring_view&, const std::wstring_view& text, bool)
{
	g_Machine.messages.emplace_back(text);
}

void Window::ShowError(const std::wstring_view&)
{
}
