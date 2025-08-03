/**
 * \file    hwid_check.cpp
 * \brief   This file contains the Hardware ID check function.
 * \author  Red Team (Denys Shavrovskyi)
 *
 * Revision History:
 * \date
 *
 */
#include "pch.h"

namespace com
{
    class CoInitializer
    {
        bool    m_CoUninit;
        DWORD   m_CoInitFlags;
    public:
        CoInitializer(DWORD CoInitFlags) noexcept
            : m_CoUninit(false)
            , m_CoInitFlags(CoInitFlags)
        {
        }

        HRESULT Init() noexcept
        {
            HRESULT result = ::CoInitializeEx(nullptr, m_CoInitFlags);
            if (FAILED(result))
                return result;

            m_CoUninit = true;
            return result;
        }

        HRESULT InitSecurity() noexcept
        {
            HRESULT result = ::CoInitializeSecurity(nullptr, -1L, nullptr, nullptr, RPC_C_AUTHN_LEVEL_DEFAULT, RPC_C_IMP_LEVEL_IMPERSONATE, nullptr, EOAC_NONE, nullptr);
            return result;
        }

        HRESULT CreateInstanceWbemLocator(__out IWbemLocator** WbemLocator) noexcept
        {
            CComPtr<IWbemLocator> wbemLocator;
            HRESULT result = ::CoCreateInstance(CLSID_WbemLocator, nullptr, CLSCTX_INPROC_SERVER, IID_IWbemLocator, reinterpret_cast<LPVOID*>(&wbemLocator));
            if (SUCCEEDED(result))
            {
                *WbemLocator = wbemLocator.Detach();
            }
            return result;
        }

        HRESULT SetProxyBlanket(IWbemServices* WbemService) noexcept
        {
            return::CoSetProxyBlanket(WbemService, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, nullptr, RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE, nullptr, EOAC_NONE);
        }

        ~CoInitializer() noexcept
        {
            if (m_CoUninit)
            {
                ::CoUninitialize();
            }
        }
    };

   const std::wstring get_hwid()
   {
        com::CoInitializer comObject(COINIT_MULTITHREADED);

        HRESULT result = comObject.Init();
        if (FAILED(result))
        {
            utils::print_error_code(L"COM initialization failed => ", result);
            return L"";
        }

        result = comObject.InitSecurity();
        if (FAILED(result))
        {
            utils::print_error_code(L"COM security initialization failed => ", result);
            return L"";
        }

        CComPtr<IWbemLocator> wbemLocator;
        result = comObject.CreateInstanceWbemLocator(&wbemLocator);
        if (FAILED(result))
        {
            utils::print_error_code(L"IWbemLocator creation failed => ", result);
            return L"";
        }

        CComPtr<IWbemServices> wbemServices;
        result = wbemLocator->ConnectServer(BSTR(L"ROOT\\CIMV2"), nullptr, nullptr, nullptr, 0L, nullptr, nullptr, &wbemServices);
        if (FAILED(result))
        {
            utils::print_error_code(L"Can't connect to the server ROOT\\CIMV2 => ", result);
            return L"";
        }

        CComPtr<IEnumWbemClassObject> wbemEnumerator;
        result = wbemServices->ExecQuery(
            BSTR(L"WQL"),
            BSTR(L"SELECT UUID FROM Win32_ComputerSystemProduct"),
            WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY,
            nullptr,
            &wbemEnumerator);

        if (FAILED(result) || (nullptr == wbemEnumerator))
        {
            utils::print_error_code(L"SELECT UUID FROM Win32_ComputerSystemProduct to the server ROOT\\CIMV2 failed => ", result);
            return L"";
        }

        ULONG returnResult = 0;

        CComPtr<IWbemClassObject> wbemClassObject;
        result = wbemEnumerator->Next(WBEM_INFINITE, 1UL, &wbemClassObject, &returnResult);
        if (FAILED(result) || (0 == returnResult))
        {
            utils::print_error_code(L"IWbemClassObject request failed => ", result);
            return L"";
        }

        CComVariant properties;
        result = wbemClassObject->Get(L"UUID", 0L, &properties, nullptr, nullptr);
        if (FAILED(result))
        {
            utils::print_error_code(L"CComVariant(UUID) request failed => ", result);
            return L"";
        }

        std::wcout << L"UUID: " << properties.bstrVal << std::endl;

        return std::wstring(properties.bstrVal);
    }

    bool check_hwid(const wchar_t* const hwid)
    {
        CString local_hwid(get_hwid().c_str());
        if (0 == local_hwid.CompareNoCase(hwid))
            return true;

        return false;
    }
}