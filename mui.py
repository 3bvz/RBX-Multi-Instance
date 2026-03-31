' multi instance '
import ctypes
import ctypes.wintypes as wintypes
import threading

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
ntdll = ctypes.WinDLL("ntdll", use_last_error=True)
advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)

robloxproc = "RobloxPlayerBeta.exe"
handlename = r"\Sessions\1\BaseNamedObjects\ROBLOX_singletonEvent"

PROCESS_DUP_HANDLE = 0x0040
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000

DUPLICATE_CLOSE_SOURCE = 0x00000001
DUPLICATE_SAME_ACCESS = 0x00000002

TH32CS_SNAPPROCESS = 0x00000002
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

STATUS_INFO_LENGTH_MISMATCH = 0xC0000004
SystemExtendedHandleInformation = 64
ObjectNameInformation = 1

TOKEN_ADJUST_PRIVILEGES = 0x0020
TOKEN_QUERY = 0x0008
SE_PRIVILEGE_ENABLED = 0x00000002


class PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("cntUsage", wintypes.DWORD),
        ("th32ProcessID", wintypes.DWORD),
        ("th32DefaultHeapID", ctypes.c_void_p),
        ("th32ModuleID", wintypes.DWORD),
        ("cntThreads", wintypes.DWORD),
        ("th32ParentProcessID", wintypes.DWORD),
        ("pcPriClassBase", wintypes.LONG),
        ("dwFlags", wintypes.DWORD),
        ("szExeFile", wintypes.WCHAR * 260),
    ]


class LUID(ctypes.Structure):
    _fields_ = [
        ("LowPart", wintypes.DWORD),
        ("HighPart", wintypes.LONG),
    ]


class LUID_AND_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ("Luid", LUID),
        ("Attributes", wintypes.DWORD),
    ]


class TOKEN_PRIVILEGES(ctypes.Structure):
    _fields_ = [
        ("PrivilegeCount", wintypes.DWORD),
        ("Privileges", LUID_AND_ATTRIBUTES * 1),
    ]


class UNICODE_STRING(ctypes.Structure):
    _fields_ = [
        ("Length", wintypes.USHORT),
        ("MaximumLength", wintypes.USHORT),
        ("Buffer", ctypes.c_void_p),
    ]


class OBJECT_NAME_INFORMATION(ctypes.Structure):
    _fields_ = [("Name", UNICODE_STRING)]


class SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX(ctypes.Structure):
    _fields_ = [
        ("Object", ctypes.c_void_p),
        ("UniqueProcessId", ctypes.c_void_p),
        ("HandleValue", ctypes.c_void_p),
        ("GrantedAccess", wintypes.ULONG),
        ("CreatorBackTraceIndex", wintypes.USHORT),
        ("ObjectTypeIndex", wintypes.USHORT),
        ("HandleAttributes", wintypes.ULONG),
        ("Reserved", wintypes.ULONG),
    ]


class SYSTEM_HANDLE_INFORMATION_EX_HEADER(ctypes.Structure):
    _fields_ = [
        ("NumberOfHandles", ctypes.c_size_t),
        ("Reserved", ctypes.c_size_t),
    ]


kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE

kernel32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
kernel32.Process32FirstW.restype = wintypes.BOOL

kernel32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
kernel32.Process32NextW.restype = wintypes.BOOL

kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
kernel32.CloseHandle.restype = wintypes.BOOL

kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
kernel32.OpenProcess.restype = wintypes.HANDLE

kernel32.GetCurrentProcess.argtypes = []
kernel32.GetCurrentProcess.restype = wintypes.HANDLE

kernel32.DuplicateHandle.argtypes = [
    wintypes.HANDLE,
    wintypes.HANDLE,
    wintypes.HANDLE,
    ctypes.POINTER(wintypes.HANDLE),
    wintypes.DWORD,
    wintypes.BOOL,
    wintypes.DWORD,
]
kernel32.DuplicateHandle.restype = wintypes.BOOL

advapi32.OpenProcessToken.argtypes = [
    wintypes.HANDLE,
    wintypes.DWORD,
    ctypes.POINTER(wintypes.HANDLE),
]
advapi32.OpenProcessToken.restype = wintypes.BOOL

advapi32.LookupPrivilegeValueW.argtypes = [
    wintypes.LPCWSTR,
    wintypes.LPCWSTR,
    ctypes.POINTER(LUID),
]
advapi32.LookupPrivilegeValueW.restype = wintypes.BOOL

advapi32.AdjustTokenPrivileges.argtypes = [
    wintypes.HANDLE,
    wintypes.BOOL,
    ctypes.POINTER(TOKEN_PRIVILEGES),
    wintypes.DWORD,
    ctypes.c_void_p,
    ctypes.c_void_p,
]
advapi32.AdjustTokenPrivileges.restype = wintypes.BOOL

ntdll.NtQuerySystemInformation.argtypes = [
    wintypes.ULONG,
    ctypes.c_void_p,
    wintypes.ULONG,
    ctypes.POINTER(wintypes.ULONG),
]
ntdll.NtQuerySystemInformation.restype = wintypes.LONG

ntdll.NtQueryObject.argtypes = [
    wintypes.HANDLE,
    wintypes.ULONG,
    ctypes.c_void_p,
    wintypes.ULONG,
    ctypes.POINTER(wintypes.ULONG),
]
ntdll.NtQueryObject.restype = wintypes.LONG


def enabledbgprev():
    token = wintypes.HANDLE()
    if not advapi32.OpenProcessToken(
        kernel32.GetCurrentProcess(),
        TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
        ctypes.byref(token),
    ):
        return False

    try:
        luid = LUID()
        if not advapi32.LookupPrivilegeValueW(None, "SeDebugPrivilege", ctypes.byref(luid)):
            return False

        tp = TOKEN_PRIVILEGES()
        tp.PrivilegeCount = 1
        tp.Privileges[0].Luid = luid
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED

        if not advapi32.AdjustTokenPrivileges(token, False, ctypes.byref(tp), 0, None, None):
            return False

        return True
    finally:
        kernel32.CloseHandle(token)


def findpid():
    pids = []
    snapshot = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if snapshot == INVALID_HANDLE_VALUE:
        return pids

    try:
        entry = PROCESSENTRY32W()
        entry.dwSize = ctypes.sizeof(PROCESSENTRY32W)

        rduphandle = kernel32.Process32FirstW(snapshot, ctypes.byref(entry))
        while rduphandle:
            if entry.szExeFile.lower() == robloxproc.lower():
                pids.append(entry.th32ProcessID)
            rduphandle = kernel32.Process32NextW(snapshot, ctypes.byref(entry))
    finally:
        kernel32.CloseHandle(snapshot)

    return pids


def qobjname(handle, result_list):
    size = 0x1000
    while size <= 0x10000:
        buf = ctypes.create_string_buffer(size)
        retlen = wintypes.ULONG()
        status = ntdll.NtQueryObject(
            handle,
            ObjectNameInformation,
            buf,
            size,
            ctypes.byref(retlen),
        ) & 0xFFFFFFFF

        if status == STATUS_INFO_LENGTH_MISMATCH:
            size = max(size * 2, retlen.value)
            continue

        if status == 0:
            oni = OBJECT_NAME_INFORMATION.from_buffer(buf)
            if oni.Name.Buffer and oni.Name.Length:
                result_list.append(
                    ctypes.wstring_at(oni.Name.Buffer, oni.Name.Length // 2)
                )
        return


def squeryobjname(handle, timeout=0.25):
    result = []
    t = threading.Thread(target=qobjname, args=(handle, result), daemon=True)
    t.start()
    t.join(timeout)
    return result[0] if result else None


def getallhandles():
    size = 0x100000
    while True:
        buf = ctypes.create_string_buffer(size)
        retlen = wintypes.ULONG()
        status = ntdll.NtQuerySystemInformation(
            SystemExtendedHandleInformation,
            buf,
            size,
            ctypes.byref(retlen),
        ) & 0xFFFFFFFF

        if status == STATUS_INFO_LENGTH_MISMATCH:
            size = max(size * 2, retlen.value + 0x10000)
            continue

        if status != 0:
            raise OSError(f"ntqsi failed: 0x{status:08X}")

        return buf


def itrhandles(buf):
    header = SYSTEM_HANDLE_INFORMATION_EX_HEADER.from_buffer(buf)
    count = header.NumberOfHandles
    base = ctypes.sizeof(SYSTEM_HANDLE_INFORMATION_EX_HEADER)
    entry_size = ctypes.sizeof(SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX)

    for i in range(count):
        yield SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX.from_buffer(buf, base + i * entry_size)


def muifunction():
    enabledbgprev()

    pids = findpid()
    if not pids:
        print(f"process not found.")
        return

    buf = getallhandles()
    handles = list(itrhandles(buf))

    print(f"found proccess, searching..")

    closed = False

    for pid in pids:
        prochandle = kernel32.OpenProcess(
            PROCESS_DUP_HANDLE | PROCESS_QUERY_LIMITED_INFORMATION,
            False,
            pid,
        )
        if not prochandle:
            print(f"failed to open process, error={ctypes.get_last_error()}")
            continue

        try:
            for entry in handles:
                entrypid = ctypes.cast(entry.UniqueProcessId, ctypes.c_void_p).value
                if entrypid != pid:
                    continue

                oghandle = wintypes.HANDLE(ctypes.cast(entry.HandleValue, ctypes.c_void_p).value)
                duphandle = wintypes.HANDLE()

                rduphandle = kernel32.DuplicateHandle(
                    prochandle,
                    oghandle,
                    kernel32.GetCurrentProcess(),
                    ctypes.byref(duphandle),
                    0,
                    False,
                    DUPLICATE_SAME_ACCESS,
                )
                if not rduphandle:
                    continue

                try:
                    objname = squeryobjname(duphandle)
                finally:
                    kernel32.CloseHandle(duphandle)

                if not objname:
                    continue

                if (
                    objname.lower() == handlename.lower()
                    or objname.lower().endswith(r"\ROBLOX_singletonEvent")
                ):
                    temphandle = wintypes.HANDLE()
                    rduphandle2 = kernel32.DuplicateHandle(
                        prochandle,
                        oghandle,
                        kernel32.GetCurrentProcess(),
                        ctypes.byref(temphandle),
                        0,
                        False,
                        DUPLICATE_CLOSE_SOURCE,
                    )
                    if rduphandle2:
                        if temphandle:
                            kernel32.CloseHandle(temphandle)
                        print(f"handle closed, handle=0x{oghandle.value:X}")
                        closed = True
                        break
                    else:
                        print(
                            f"unable to close "
                            f"handle=0x{oghandle.value:X}, error={ctypes.get_last_error()}"
                        )

            if closed:
                break
        finally:
            kernel32.CloseHandle(prochandle)

    if not closed:
        print("the handle wasnt found, are you sure roblox is open?")


muifunction()