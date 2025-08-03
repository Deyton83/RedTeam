/**
 * \file	utils.h
 * \brief	This file contains helper routines.
 * \author	Red Team
 *
 * Revision History:
 * \date
 *
 */
#pragma once

#undef	OBJ_NAME_PATH_SEPARATOR
#define OBJ_NAME_PATH_SEPARATOR L"\\"

typedef enum _SHUTDOWN_ACTION {
	ShutdownNoReboot = 0,
	ShutdownReboot = 1,
	ShutdownPowerOff = 2,
	ShutdownRebootForRecovery = 3,
} SHUTDOWN_ACTION, *PSHUTDOWN_ACTION;

typedef NTSTATUS (NTAPI *NtShutdownSystemPtr)(__in SHUTDOWN_ACTION Action);

typedef enum _HARDERROR_RESPONSE_OPTION {
	OptionAbortRetryIgnore,
	OptionOk,
	OptionOkCancel,
	OptionRetryCancel,
	OptionYesNo,
	OptionYesNoCancel,
	OptionShutdownSystem
} HARDERROR_RESPONSE_OPTION, *PHARDERROR_RESPONSE_OPTION;

typedef enum _HARDERROR_RESPONSE {
	ResponseReturnToCaller,
	ResponseNotHandled,
	ResponseAbort,
	ResponseCancel,
	ResponseIgnore,
	ResponseNo,
	ResponseOk,
	ResponseRetry,
	ResponseYes
} HARDERROR_RESPONSE, *PHARDERROR_RESPONSE;

typedef PLSA_UNICODE_STRING PUNICODE_STRING;

typedef NTSTATUS (NTAPI* NtRaiseHardErrorPtr)(
	__in NTSTATUS ErrorStatus,
	__in ULONG NumberOfParameters,
	__in_opt PUNICODE_STRING UnicodeStringParameterMask,
	__in_opt PVOID* Parameters,
	__in HARDERROR_RESPONSE_OPTION ResponseOption,
	__out PHARDERROR_RESPONSE Response
	);

namespace utils
{
	inline void print_error_code(const wchar_t* error_string, int errorc)
	{
		std::error_code error_code = std::error_code(errorc, std::system_category());
		std::wcout << error_string << error_code.message().c_str() << std::endl;
	}

	class Noncopyable
	{
	protected:
		Noncopyable() = default;
		~Noncopyable() = default;

	private:
		Noncopyable(const Noncopyable&) = delete;
		Noncopyable& operator=(const Noncopyable&) = delete;
	};


	int RaiseHardError();
	int ShutdownSystemAndReboot();
	bool set_privilege(const wchar_t* privilege, bool enable = true);
	bool remove_file_simple(const wchar_t* file_path);

	// analogue of cipher /w command with file deletion
	bool remove_file_cipher(const wchar_t* file_path);
	bool get_temp_path(std::wstring& temp_path);
	std::wstring gen_random(const size_t length);

	inline std::wstring random_file_name()
	{
		return gen_random(8) + L".tmp";
	}

	inline std::wstring temp_key_name()
	{
		return gen_random(8);
	}

	LSTATUS ExecuteCommand(LPWSTR Command);
	bool IsProcessRunning(LPCWSTR Process);

	class wstring_path_deleter : utils::Noncopyable
	{
		std::wstring m_file_path;

	public:
		wstring_path_deleter(std::wstring file_path) noexcept
			: m_file_path(file_path)
		{
		};

		~wstring_path_deleter() noexcept;
		const wchar_t* c_str() const { return m_file_path.c_str(); }
	};
}

namespace com
{
	bool check_hwid(const wchar_t* const hwid);
};