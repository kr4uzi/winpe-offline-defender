#include "scan_log.h"

#include <algorithm>
#include <cstddef>
#include <cstdlib>

using namespace defender_offline;

namespace {
	void append(std::wstring& text, char32_t point)
	{
		if constexpr (sizeof(wchar_t) == 2) {
			if (point >= 0x10000) {
				point -= 0x10000;
				text += static_cast<wchar_t>(0xD800 + (point >> 10));
				text += static_cast<wchar_t>(0xDC00 + (point & 0x3FF));
				return;
			}
		}

		text += static_cast<wchar_t>(point);
	}

	std::wstring decode_utf16(std::string_view bytes)
	{
		auto unit = [&](std::size_t at) {
			return static_cast<char32_t>(static_cast<unsigned char>(bytes[at]) | static_cast<unsigned char>(bytes[at + 1]) << 8);
		};

		auto text = std::wstring{};
		text.reserve(bytes.size() / 2);
		for (auto at = std::size_t{ 0 }; at + 1 < bytes.size(); at += 2) {
			auto high = unit(at);
			if (high >= 0xD800 && high < 0xDC00 && at + 3 < bytes.size()) {
				auto low = unit(at + 2);
				if (low >= 0xDC00 && low < 0xE000) {
					::append(text, 0x10000 + ((high - 0xD800) << 10) + (low - 0xDC00));
					at += 2;
					continue;
				}
			}

			::append(text, high);
		}

		return text;
	}

	std::wstring decode_utf8(std::string_view bytes)
	{
		auto text = std::wstring{};
		text.reserve(bytes.size());
		for (auto at = std::size_t{ 0 }; at < bytes.size();) {
			auto lead = static_cast<unsigned char>(bytes[at]);
			auto length = lead < 0x80 ? 1 : (lead >> 5) == 0x6 ? 2 : (lead >> 4) == 0xE ? 3 : (lead >> 3) == 0x1E ? 4 : 0;
			auto point = static_cast<char32_t>(length == 1 ? lead : length == 2 ? lead & 0x1F : length == 3 ? lead & 0x0F : lead & 0x07);
			auto valid = length > 0 && at + length <= bytes.size();
			for (auto next = 1; valid && next < length; next++) {
				auto continuation = static_cast<unsigned char>(bytes[at + next]);
				valid = (continuation & 0xC0) == 0x80;
				point = point << 6 | (continuation & 0x3F);
			}

			// a byte that is no UTF-8 is most likely from the local code page: keep it as what Latin-1 says
			::append(text, valid ? point : lead);
			at += valid ? length : 1;
		}

		return text;
	}

	std::wstring_view trim(std::wstring_view text, std::wstring_view characters = L" \t\r.")
	{
		while (!text.empty() && characters.find(text.back()) != std::wstring_view::npos)
			text.remove_suffix(1);
		while (!text.empty() && characters.find(text.front()) != std::wstring_view::npos)
			text.remove_prefix(1);
		return text;
	}

	// the text after `marker` up to `end` (or the end of the line)
	std::optional<std::wstring_view> between(std::wstring_view line, std::wstring_view marker, std::wstring_view end = {})
	{
		auto start = line.find(marker);
		if (start == std::wstring_view::npos)
			return std::nullopt;

		auto rest = line.substr(start + marker.size());
		return end.empty() ? rest : rest.substr(0, rest.find(end));
	}

	class Parser
	{
		ScanReport& m_Report;
		// the lines after an ignored "Unknown" entry belong to it
		bool m_Skipping = false;

	public:
		explicit Parser(ScanReport& report)
			: m_Report{ report }
		{

		}

		void Line(std::wstring_view line)
		{
			if (auto count = between(line, L"Number of threats from scan: "))
				m_Report.threat_count = std::wcstol(std::wstring{ *count }.c_str(), nullptr, 10);

			if (auto result = between(line, L"Offline scan completed with "))
				m_Report.result = trim(*result);

			// "1: Found Virus:DOS/EICAR_Test_File (0x80008a1b)."
			if (auto found = between(line, L": Found "); found && found->find(L" (0x") != std::wstring_view::npos) {
				auto separator = found->rfind(L" (0x");
				auto name = found->substr(0, separator);
				m_Skipping = name == L"Unknown";
				if (!m_Skipping) {
					auto detection = Detection{};
					detection.id = trim(found->substr(separator + 2), L" ).\t\r");
					detection.name = name;
					m_Report.threats.push_back(std::move(detection));
				}
				return;
			}

			// "Resource 1: Main OS based Path = C:\...\eicar.com  WinRE based Path = C:\...\eicar.com."
			// registry resources have no Main OS path: they are not files
			if (auto path = between(line, L"Main OS based Path = ", L"  WinRE based Path = ")) {
				if (m_Skipping || m_Report.threats.empty() || trim(*path).empty())
					return;

				auto local = between(line, L"WinRE based Path = ");
				auto file = DetectedFile{ std::wstring{ trim(*path) }, std::wstring{ trim(local ? *local : *path) } };
				auto& files = m_Report.threats.back().files;
				if (std::ranges::none_of(files, [&](const auto& known) { return known.path == file.path; }))
					files.push_back(std::move(file));
				return;
			}

			// "Remediation: Successfully completed action Quarantine on threat 0x80008a1b."
			// "Remediation: Failed for action Allow on threat 0x3882c9577ffffffe. hr = 0x0."
			auto succeeded = between(line, L"Remediation: Successfully completed action ", L" on threat ");
			auto failed = succeeded ? std::nullopt : between(line, L"Remediation: Failed for action ", L" on threat ");
			if (succeeded || failed) {
				auto id = between(line, L" on threat ");
				auto threat = std::ranges::find_if(m_Report.threats, [&](const auto& known) {
					return known.id == trim(id->substr(0, id->find(L' ')));
				});
				// a later failure does not overwrite an action that worked
				if (threat != m_Report.threats.end() && (succeeded || threat->action.empty())) {
					threat->action = std::wstring{ trim(succeeded ? *succeeded : *failed) };
					threat->action_failed = !succeeded;
				}
			}
		}
	};
}

std::wstring defender_offline::decode_log(std::string_view bytes)
{
	if (bytes.starts_with("\xFF\xFE"))
		return ::decode_utf16(bytes.substr(2));

	if (bytes.starts_with("\xEF\xBB\xBF"))
		bytes.remove_prefix(3);

	return ::decode_utf8(bytes);
}

ScanReport defender_offline::parse_scan_log(std::string_view bytes)
{
	auto text = decode_log(bytes);
	auto report = ScanReport{};

	// every run starts with "START<tab><time>". "STARTING CLEANING" and the like do not count
	auto start = text.starts_with(L"START\t") ? std::size_t{ 0 } : std::wstring::npos;
	if (auto last = text.rfind(L"\nSTART\t"); last != std::wstring::npos)
		start = last + 1;
	if (start == std::wstring::npos)
		return report;

	report.found = true;
	auto parser = Parser{ report };
	auto rest = std::wstring_view{ text }.substr(start);
	while (!rest.empty()) {
		auto end = rest.find(L'\n');
		auto line = rest.substr(0, end);
		if (line.ends_with(L'\r'))
			line.remove_suffix(1);

		parser.Line(line);
		rest = end == std::wstring_view::npos ? std::wstring_view{} : rest.substr(end + 1);
	}

	return report;
}
