/**
 * \file	reghelper.cpp
 * \brief	This file contains registry helper routines.
 * \author	Red Team (Denys Shavrovskyi)
 *
 * Revision History:
 * \date
 *
 */
#include "pch.h"

namespace reg
{
	LPCWSTR RootKeyStringFromHKEY(HKEY RootKey)
	{
		LPCWSTR rootKeyString = nullptr;
		if (HKEY_LOCAL_MACHINE == RootKey)
		{
			rootKeyString = L"HKLM";
		}
		else if (HKEY_CURRENT_USER == RootKey)
		{
			rootKeyString = L"HKCU";
		}
		else if (HKEY_USERS == RootKey)
		{
			rootKeyString = L"HKU";
		}
		else if (HKEY_CLASSES_ROOT == RootKey)
		{
			rootKeyString = L"HKCR";
		}
		else if (HKEY_CURRENT_CONFIG == RootKey)
		{
			rootKeyString = L"HKCC";
		}
		return rootKeyString;
	}

	// class RegLoader methods implementation
	LSTATUS RegLoader::LoadKeyExternalCmd() noexcept
	{
		LPCWSTR rootKeyString = RootKeyStringFromHKEY(m_RootKey);
		if (nullptr == rootKeyString)
		{
			return ERROR_NOT_SUPPORTED;
		}

		try
		{
			// Create command, e.g. reg load HKLM\Software C:\Users\User\AppData\Local\Software.hiv
			std::wstring command = L"reg load ";
			command += rootKeyString;
			command += OBJ_NAME_PATH_SEPARATOR;
			command += m_SubKeyName;
			command += L" ";
			command += m_FilePath;

			return utils::ExecuteCommand(command.data());
		}
		catch (std::bad_alloc&)
		{
			return ERROR_NOT_ENOUGH_MEMORY;
		}
	}

	LSTATUS RegLoader::UnLoadKeyExternalCmd() noexcept
	{
		LPCWSTR rootKeyString = RootKeyStringFromHKEY(m_RootKey);
		if (nullptr == rootKeyString)
		{
			return ERROR_NOT_SUPPORTED;
		}

		try
		{
			// Create command, e.g. reg unload HKLM\Software
			std::wstring command = L"reg unload ";
			command += rootKeyString;
			command += OBJ_NAME_PATH_SEPARATOR;
			command += m_SubKeyName;

			return utils::ExecuteCommand(command.data());
		}
		catch (std::bad_alloc&)
		{
			return ERROR_NOT_ENOUGH_MEMORY;
		}
	}

	RegLoader::~RegLoader() noexcept
	{
		if (!m_IsUnloaded)
		{
			if (NO_ERROR == m_Status)
			{
				m_Status = this->UnLoadKey();
				if (NO_ERROR != m_Status)
				{
					utils::print_error_code(L"RegLoader::RegUnLoadKey() failed => ", m_Status);
				}
				else
				{
					utils::remove_file_cipher(m_FilePath);
				}
			}
		}
	};

	LSTATUS RegLoader::LoadKey(bool LoadExternalCmd) noexcept
	{
		m_LoadedExternalCmd = LoadExternalCmd;
		if (!LoadExternalCmd)
		{
			m_Status = ::RegLoadKey(m_RootKey, m_SubKeyName, m_FilePath);
			return m_Status;
		}

		m_Status = this->LoadKeyExternalCmd();
		return m_Status;
	}

	LSTATUS RegLoader::UnLoadKey() noexcept
	{
		if (m_IsUnloaded)
			return ERROR_ALREADY_WIN32;

		m_IsUnloaded = true;
		if (NO_ERROR != m_Status)
			return m_Status;

		if (!m_LoadedExternalCmd)
		{
			m_Status = ::RegUnLoadKey(m_RootKey, m_SubKeyName);
			return m_Status;
		}
		m_Status = this->UnLoadKeyExternalCmd();
		return m_Status;
	}

	// class RegSaver methods implementation
	LSTATUS RegSaver::SaveKeyExternalCmd() noexcept
	{
		LPCWSTR rootKeyString = RootKeyStringFromHKEY(m_RootKey);
		if (nullptr == rootKeyString)
		{
			return ERROR_NOT_SUPPORTED;
		}

		try
		{
			// Create command, e.g. reg save HKLM\Software C:\Users\User\AppData\Local\Software.hiv
			std::wstring command = L"reg save ";
			command += rootKeyString;
			command += OBJ_NAME_PATH_SEPARATOR;
			command += m_SubKeyName;
			command += L" ";
			command += m_FilePath;

			return utils::ExecuteCommand(command.data());
		}
		catch (std::bad_alloc&)
		{
			return ERROR_NOT_ENOUGH_MEMORY;
		}
	}

	LSTATUS RegSaver::SaveKey(bool ExternalCommand) noexcept
	{
		if (!ExternalCommand)
		{
			try
			{
				CRegKey targetKey;
				LSTATUS status = targetKey.Open(m_RootKey, m_SubKeyName);
				if (NO_ERROR != status)
				{
					std::wstring error_string = L"CRegKey::Open(HKEY hRoot, SubKey) failed for ";
					error_string += m_SubKeyName;
					error_string += L" => ";
					utils::print_error_code(error_string.c_str(), status);
					return status;
				}

				m_Status = ::RegSaveKey(targetKey, m_FilePath, nullptr);
				if (NO_ERROR == m_Status)
					return m_Status;
			}
			catch (std::bad_alloc&)
			{
				return ERROR_NOT_ENOUGH_MEMORY;
			}
		}

		m_Status = this->SaveKeyExternalCmd();
		return m_Status;
	}

	// class RegRestorer methods implementation
	LSTATUS RegRestorer::RegRestoreKeyExternalCmd() noexcept
	{
		LPCWSTR rootKeyString = RootKeyStringFromHKEY(m_RootKey);
		if (nullptr == rootKeyString)
		{
			return ERROR_NOT_SUPPORTED;
		}

		try
		{
			// Create command, e.g. reg restore HKLM\Software C:\Users\User\AppData\Local\Software.hiv
			std::wstring command = L"reg restore ";
			command += rootKeyString;
			command += OBJ_NAME_PATH_SEPARATOR;
			command += m_SubKeyName;
			command += L" ";
			command += m_FilePath;

			return utils::ExecuteCommand(command.data());
		}
		catch (std::bad_alloc&)
		{
			return ERROR_NOT_ENOUGH_MEMORY;
		}
	}

	LSTATUS RegRestorer::RestoreKey(bool ExternalCommand) noexcept
	{
		if (!ExternalCommand)
		{
			try
			{
				CRegKey keyHandle;
				LSTATUS status = keyHandle.Open(m_RootKey, m_SubKeyName);
				if (NO_ERROR != status)
				{
					utils::print_error_code(L"RegRestoreKey => CRegKey::Open() failed => ", status);
					return status;
				}

				status = ::RegRestoreKey(keyHandle, m_FilePath, REG_FORCE_RESTORE);
				if (NO_ERROR == status)
					return status;
			}
			catch (std::bad_alloc&)
			{
				return ERROR_NOT_ENOUGH_MEMORY;
			}
		}

		return RegRestoreKeyExternalCmd();
	}
} // namespace reg