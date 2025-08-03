#pragma once

#include <Windows.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <iostream>
#include <string>
#include <vector>
#include <filesystem>
#include <fstream>
#include <strsafe.h>
#include <atlbase.h>
#include <atlstr.h>
#include <lsalookup.h>
#include <comdef.h>
#include <Wbemidl.h>
#pragma comment(lib, "wbemuuid.lib")

#define WIN32_NO_STATUS
#include <ntstatus.h>

#include "utils.h"
#include "reghelper.h"



