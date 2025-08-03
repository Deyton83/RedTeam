/**
 * \file	reghelper.h
 * \brief	This file contains registry helper routines.
 * \author	Red Team
 *
 * Revision History:
 * \date
 *
 */
#pragma once

#define IFEO_ORGKEY_NAME		L"Image File Execution Options"
#define IFEO_NEWKEY_NAME		L"IFEO"
#define IFEO_PARENT_NAME		L"Microsoft\\Windows NT\\CurrentVersion"
#define RUNONCE_KEY_PATH		L"Microsoft\\Windows\\CurrentVersion\\RunOnce"
#define IFEO_KEY_PATH			IFEO_PARENT_NAME OBJ_NAME_PATH_SEPARATOR IFEO_ORGKEY_NAME OBJ_NAME_PATH_SEPARATOR

namespace reg
{
	class RegLoader : utils::Noncopyable
	{
		LSTATUS m_Status;
		HKEY	m_RootKey;
		LPCWSTR m_SubKeyName;
		LPCWSTR m_FilePath;
		bool	m_LoadedExternalCmd;
		bool	m_IsUnloaded;

		LSTATUS LoadKeyExternalCmd() noexcept;
		LSTATUS UnLoadKeyExternalCmd() noexcept;

	public:
		RegLoader(HKEY RootKey, LPCWSTR SubKeyName, LPCWSTR FilePath) noexcept
			: m_RootKey(RootKey)
			, m_SubKeyName(SubKeyName)
			, m_FilePath(FilePath)
			, m_Status(ERROR_NOT_FOUND)
			, m_LoadedExternalCmd(false)
			, m_IsUnloaded(false)
		{
		};

		~RegLoader() noexcept;

		LSTATUS LoadKey(bool LoadExternalCmd = false) noexcept;
		LSTATUS UnLoadKey() noexcept;
	};

	class RegSaver : utils::Noncopyable
	{
		LSTATUS m_Status;
		HKEY	m_RootKey;
		LPCWSTR m_SubKeyName;
		LPCWSTR m_FilePath;

		LSTATUS SaveKeyExternalCmd() noexcept;

	public:
		RegSaver(HKEY RootKey, LPCWSTR SubKey, LPCWSTR FilePath) noexcept
			: m_RootKey(RootKey)
			, m_SubKeyName(SubKey)
			, m_FilePath(FilePath)
			, m_Status(ERROR_ACCESS_DENIED)
		{
		};

		~RegSaver() noexcept
		{
		};

		LSTATUS SaveKey(bool ExternalCommand = false) noexcept;
	};

	class RegRenamer : utils::Noncopyable
	{
		HKEY	m_RootKey;
		LPCWSTR m_KeyNameOld;
		LPCWSTR m_KeyNameNew;

	public:
		RegRenamer(HKEY RootKey, LPCWSTR KeyNameOld, LPCWSTR KeyNameNew) noexcept
			: m_RootKey(RootKey)
			, m_KeyNameOld(KeyNameOld)
			, m_KeyNameNew(KeyNameNew)
		{
		};

		~RegRenamer() noexcept
		{
		};

		inline LSTATUS RenameKey() noexcept
		{
			return ::RegRenameKey(m_RootKey, m_KeyNameOld, m_KeyNameNew);
		}

		inline LSTATUS UnRenameKey() noexcept
		{
			return ::RegRenameKey(m_RootKey, m_KeyNameNew, m_KeyNameOld);
		}
	};

	class RegRestorer : utils::Noncopyable
	{
		HKEY	m_RootKey;
		LPCWSTR m_SubKeyName;
		LPCWSTR m_FilePath;

		LSTATUS RegRestoreKeyExternalCmd() noexcept;

	public:
		RegRestorer(HKEY RootKey, LPCWSTR SubKeyName, LPCWSTR FilePath) noexcept
			: m_RootKey(RootKey)
			, m_SubKeyName(SubKeyName)
			, m_FilePath(FilePath)
		{
		};

		~RegRestorer() noexcept
		{
		};

		LSTATUS RestoreKey(bool ExternalCommand = false) noexcept;
	};
} // namespace reg
