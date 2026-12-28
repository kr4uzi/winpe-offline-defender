#include "log.h"
#include "machine.h"
#include "win32.h"

#include <format>
#include <memory>
#include <oleauto.h>
#include <wbemidl.h>

using namespace defender_offline;

// BitLocker through its WMI provider, Win32_EncryptableVolume in ROOT\CIMV2\Security\MicrosoftVolumeEncryption: the
// documented interface (manage-bde uses it too), rather than parsing manage-bde's text
namespace {
	struct Releaser
	{
		void operator()(IUnknown* object) const noexcept { object->Release(); }
	};
	template<typename T>
	using Com = std::unique_ptr<T, Releaser>;

	// COM on the worker thread, for the time of one call
	class Apartment
	{
		HRESULT m_Result;

	public:
		Apartment() : m_Result{ CoInitializeEx(nullptr, COINIT_MULTITHREADED) } {}
		~Apartment() { if (SUCCEEDED(m_Result)) CoUninitialize(); }
		Apartment(const Apartment&) = delete;
		Apartment& operator=(const Apartment&) = delete;
	};

	class Bstr
	{
		BSTR m_String;

	public:
		explicit Bstr(const std::wstring& text) : m_String{ SysAllocStringLen(text.data(), static_cast<UINT>(text.size())) } {}
		~Bstr() { SysFreeString(m_String); }
		Bstr(const Bstr&) = delete;
		Bstr& operator=(const Bstr&) = delete;
		operator BSTR() const { return m_String; }
	};

	struct Variant
	{
		VARIANT value;
		Variant() { VariantInit(&value); }
		~Variant() { VariantClear(&value); }
		Variant(const Variant&) = delete;
		Variant& operator=(const Variant&) = delete;
	};

	void check(HRESULT result, const std::wstring_view& operation)
	{
		if (FAILED(result))
			throw system_error(operation, static_cast<std::uint32_t>(result));
	}

	// the provider wants its calls encrypted (packet privacy), as manage-bde and PowerShell make them
	void secure(IUnknown* proxy)
	{
		check(CoSetProxyBlanket(proxy, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, nullptr, RPC_C_AUTHN_LEVEL_PKT_PRIVACY, RPC_C_IMP_LEVEL_IMPERSONATE, nullptr, EOAC_NONE),
			L"Secure the BitLocker WMI connection");
	}

	Com<IWbemServices> connect()
	{
		IWbemLocator* locator = nullptr;
		check(CoCreateInstance(CLSID_WbemLocator, nullptr, CLSCTX_INPROC_SERVER, IID_IWbemLocator, reinterpret_cast<void**>(&locator)), L"Start WMI");
		auto locatorOwner = Com<IWbemLocator>{ locator };

		IWbemServices* services = nullptr;
		check(locator->ConnectServer(Bstr{ L"ROOT\\CIMV2\\Security\\MicrosoftVolumeEncryption" }, nullptr, nullptr, nullptr, 0, nullptr, nullptr, &services),
			L"Connect to BitLocker's WMI provider");
		auto owner = Com<IWbemServices>{ services };
		secure(services);
		return owner;
	}

	std::wstring text(IWbemClassObject* object, const wchar_t* name)
	{
		auto value = Variant{};
		if (FAILED(object->Get(name, 0, &value.value, nullptr, nullptr)) || value.value.vt != VT_BSTR || !value.value.bstrVal)
			return {};
		return value.value.bstrVal;
	}

	std::uint32_t number(IWbemClassObject* object, const wchar_t* name, std::uint32_t fallback = 0xFFFFFFFF)
	{
		auto value = Variant{};
		if (FAILED(object->Get(name, 0, &value.value, nullptr, nullptr)) || FAILED(VariantChangeType(&value.value, &value.value, 0, VT_UI4)))
			return fallback;
		return value.value.ulVal;
	}

	// one method of one volume. `fill` sets the in-parameters; the out-parameters come back (ReturnValue is the
	// method's own result, an HRESULT)
	template<typename Fill>
	Com<IWbemClassObject> call(IWbemServices* services, const std::wstring& path, const wchar_t* method, Fill fill)
	{
		IWbemClassObject* definition = nullptr;
		check(services->GetObject(Bstr{ L"Win32_EncryptableVolume" }, 0, nullptr, &definition, nullptr), L"Read Win32_EncryptableVolume");
		auto definitionOwner = Com<IWbemClassObject>{ definition };

		IWbemClassObject* signature = nullptr;
		check(definition->GetMethod(method, 0, &signature, nullptr), std::format(L"Find BitLocker's {}", method));
		auto signatureOwner = Com<IWbemClassObject>{ signature };
		auto parameters = Com<IWbemClassObject>{};
		if (signature) {
			IWbemClassObject* instance = nullptr;
			check(signature->SpawnInstance(0, &instance), std::format(L"Prepare BitLocker's {}", method));
			parameters.reset(instance);
			fill(instance);
		}

		IWbemClassObject* output = nullptr;
		check(services->ExecMethod(Bstr{ path }, Bstr{ method }, 0, nullptr, parameters.get(), &output, nullptr), std::format(L"BitLocker's {}", method));
		return Com<IWbemClassObject>{ output };
	}

	void put(IWbemClassObject* parameters, const wchar_t* name, VARIANT& value)
	{
		check(parameters->Put(name, 0, &value, 0), std::format(L"Set {}", name));
	}

	std::uint32_t simple(IWbemServices* services, const std::wstring& path, const wchar_t* method, const wchar_t* result)
	{
		auto output = call(services, path, method, [](IWbemClassObject*) {});
		return output && number(output.get(), L"ReturnValue") == 0 ? number(output.get(), result) : 0xFFFFFFFF;
	}

	// "{A1B2C3D4-...}" of the numerical password (recovery key) protectors -> "A1B2C3D4"
	std::vector<std::wstring> recovery_key_ids(IWbemServices* services, const std::wstring& path)
	{
		auto output = call(services, path, L"GetKeyProtectors", [](IWbemClassObject* parameters) {
			auto type = Variant{};
			type.value.vt = VT_I4;
			type.value.lVal = 3;    // numerical password
			put(parameters, L"KeyProtectorType", type.value);
		});

		auto ids = std::vector<std::wstring>{};
		auto value = Variant{};
		if (!output || FAILED(output->Get(L"VolumeKeyProtectorID", 0, &value.value, nullptr, nullptr)) || value.value.vt != (VT_ARRAY | VT_BSTR))
			return ids;

		auto array = value.value.parray;
		auto lower = LONG{}, upper = LONG{};
		SafeArrayGetLBound(array, 1, &lower);
		SafeArrayGetUBound(array, 1, &upper);
		for (auto index = lower; index <= upper; index++) {
			BSTR id = nullptr;
			if (FAILED(SafeArrayGetElement(array, &index, &id)) || !id)
				continue;
			auto full = std::wstring{ id };
			SysFreeString(id);
			auto start = full.starts_with(L"{") ? std::size_t{ 1 } : std::size_t{ 0 };
			ids.push_back(full.substr(start, 8));
		}

		return ids;
	}

	struct Volume
	{
		std::wstring path;      // the WMI object path, for ExecMethod
		std::wstring device;
		std::wstring drive;
		std::uint32_t type = 0xFFFFFFFF;    // 0 operating system, 1 fixed data, 2 removable
	};

	std::vector<Volume> volumes(IWbemServices* services)
	{
		IEnumWbemClassObject* enumerator = nullptr;
		check(services->ExecQuery(Bstr{ L"WQL" }, Bstr{ L"SELECT * FROM Win32_EncryptableVolume" }, WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, nullptr, &enumerator),
			L"List the volumes BitLocker knows");
		auto owner = Com<IEnumWbemClassObject>{ enumerator };
		secure(enumerator);

		auto found = std::vector<Volume>{};
		while (true) {
			IWbemClassObject* object = nullptr;
			auto returned = ULONG{};
			if (enumerator->Next(static_cast<LONG>(WBEM_INFINITE), 1, &object, &returned) != WBEM_S_NO_ERROR || !returned)
				break;
			auto objectOwner = Com<IWbemClassObject>{ object };
			found.push_back({ text(object, L"__PATH"), text(object, L"DeviceID"), text(object, L"DriveLetter"), number(object, L"VolumeType") });
		}

		return found;
	}

	const wchar_t* describe_protection(std::uint32_t status)
	{
		switch (status) {
		case 0: return L"protection off";
		case 1: return L"protection on";
		case 2: return L"protection unknown";
		default: return L"protection ?";
		}
	}

	const wchar_t* describe_conversion(std::uint32_t status)
	{
		switch (status) {
		case 0: return L"not encrypted";
		case 1: return L"fully encrypted";
		case 2: return L"encrypting";
		case 3: return L"decrypting";
		case 4: return L"encryption paused";
		case 5: return L"decryption paused";
		default: return L"conversion ?";
		}
	}
}

task<std::vector<LockedVolume>> BitLocker::FindLocked()
{
	co_return co_await m_Worker.Run([] {
		auto locked = std::vector<LockedVolume>{};
		try {
			auto apartment = Apartment{};
			auto services = connect();
			for (const auto& volume : volumes(services.get())) {
				// removable drives are not scanned
				if (volume.type == 2)
					continue;

				auto conversion = simple(services.get(), volume.path, L"GetConversionStatus", L"ConversionStatus");
				auto protection = simple(services.get(), volume.path, L"GetProtectionStatus", L"ProtectionStatus");
				auto lock = simple(services.get(), volume.path, L"GetLockStatus", L"LockStatus");
				auto name = volume.drive.empty() ? volume.device : volume.drive;
				// a locked volume cannot tell its conversion status: it reports it as unknown
				if (conversion == 0 && lock != 1)
					continue;

				auto entry = LockedVolume{ name, volume.device, {} };
				if (lock == 1)
					entry.key_ids = recovery_key_ids(services.get(), volume.path);
				auto ids = std::wstring{};
				for (const auto& id : entry.key_ids)
					ids += L" " + id;
				// a locked volume cannot tell what it holds: WMI calls it a data volume then
				log(std::format(L"BitLocker: {} ({}), {}, {}, {}, {}{}", name, volume.device, volume.type == 0 ? L"operating system volume" : L"volume",
					describe_protection(protection), describe_conversion(conversion), lock == 1 ? L"locked" : lock == 0 ? L"unlocked" : L"lock state ?",
					lock == 1 ? (ids.empty() ? std::wstring{ L", no recovery key" } : L", recovery key ID" + ids) : std::wstring{}));
				if (lock == 1)
					locked.push_back(std::move(entry));
			}
		}
		catch (const std::exception& e) {
			// without the provider (or WMI) nothing can be unlocked anyway: the drives just stay unreadable
			log(L"BitLocker: " + describe(e));
		}

		return locked;
	});
}

task<UnlockResult> BitLocker::Unlock(LockedVolume volume, std::wstring recovery_key)
{
	co_return co_await m_Worker.Run([&] {
		auto result = UnlockResult{};
		try {
			auto apartment = Apartment{};
			auto services = connect();
			auto path = std::wstring{};
			for (const auto& candidate : volumes(services.get())) {
				if (candidate.device == volume.device)
					path = candidate.path;
			}
			if (path.empty())
				throw Error{ std::format(L"BitLocker no longer lists {}.", volume.drive) };

			auto output = call(services.get(), path, L"UnlockWithNumericalPassword", [&](IWbemClassObject* parameters) {
				auto key = Variant{};
				key.value.vt = VT_BSTR;
				key.value.bstrVal = SysAllocStringLen(recovery_key.data(), static_cast<UINT>(recovery_key.size()));
				put(parameters, L"NumericalPassword", key.value);
				SecureZeroMemory(key.value.bstrVal, recovery_key.size() * sizeof(wchar_t));
			});
			SecureZeroMemory(recovery_key.data(), recovery_key.size() * sizeof(wchar_t));

			auto code = output ? number(output.get(), L"ReturnValue") : 0xFFFFFFFF;
			result.unlocked = code == 0;
			// FVE_E_FAILED_AUTHENTICATION: the key is not one of this volume's
			result.wrong_key = code == 0x80310027;
			if (!result.unlocked)
				result.error = system_error(L"UnlockWithNumericalPassword", code).message();
			log(std::format(L"BitLocker: unlock {} with a recovery key: {}", volume.drive,
				result.unlocked ? std::wstring{ L"unlocked" } : std::format(L"refused, 0x{:08X}{}", code, result.wrong_key ? L" (wrong key)" : L"")));
		}
		catch (const std::exception& e) {
			SecureZeroMemory(recovery_key.data(), recovery_key.size() * sizeof(wchar_t));
			result.error = describe(e);
			log(std::format(L"BitLocker: unlock {}: {}", volume.drive, result.error));
		}

		return result;
	});
}
