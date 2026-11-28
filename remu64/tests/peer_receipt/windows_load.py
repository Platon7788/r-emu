"""Read-only Windows occupancy counters, including the native host-lock parent."""
import ctypes as C
from ctypes import wintypes as W
import os
from pathlib import Path
import sys
import time

BUILDERS = set("cargo rustc rustdoc cl link lld-link ninja cmake msbuild clang clang-cl gcc g++ xtask dotnet".split())


def contenders(procs, me, holder):
    ancestors = set()
    pid = me
    while pid in procs and pid not in ancestors:
        ancestors.add(pid)
        pid = procs[pid][1]
    if holder == me or holder not in ancestors or procs[holder][0].lower() != "xtask.exe":
        raise ValueError("launch under the project xtask host-lock")
    allowed = {holder}
    parent = procs[holder][1]
    while parent in ancestors and parent not in allowed and procs[parent][0].lower() == "cargo.exe":
        allowed.add(parent)  # cargo xtask launcher, not other cargo sessions
        parent = procs[parent][1]
    return sorted((i, name.lower()) for i,(name,_) in procs.items()
                  if i not in allowed and name.lower().removesuffix(".exe") in BUILDERS)


def reader(root):
    if sys.platform != "win32" or C.sizeof(C.c_void_p) != 8:
        raise ValueError("requires Windows x64")
    claim = os.environ.get("REMU64_HOST_LOCK_HELD", "").rpartition("|")
    if not claim[0] or not claim[2].isdecimal() or os.environ.get("REMU64_HOST_LOCK"):
        raise ValueError("requires the default machine-wide xtask host-lock")
    pid = int(claim[2])
    sidecar = Path(claim[0]+".holder")
    owner = dict(line.split("=", 1) for line in sidecar.read_text(encoding="utf-8").splitlines() if "=" in line)
    if owner.get("pid") != str(pid) or Path(owner.get("worktree", "")).resolve() != root:
        raise ValueError("host-lock holder does not match this checkout")
    k = C.WinDLL("kernel32", use_last_error=True)

    class Entry(C.Structure):
        _fields_ = [("size",W.DWORD),("usage",W.DWORD),("pid",W.DWORD),("heap",C.c_size_t),
                    ("module",W.DWORD),("threads",W.DWORD),("parent",W.DWORD),("priority",W.LONG),
                    ("flags",W.DWORD),("name",W.WCHAR*260)]

    def bind(name, args, ret):
        f = getattr(k, name)
        f.argtypes, f.restype = args, ret
        return f
    if bind("GetActiveProcessorGroupCount", [], W.WORD)() != 1:
        raise ValueError("load monitoring requires a single processor group")
    snap = bind("CreateToolhelp32Snapshot", [W.DWORD,W.DWORD], W.HANDLE)
    first = bind("Process32FirstW", [W.HANDLE,C.POINTER(Entry)], W.BOOL)
    nxt = bind("Process32NextW", [W.HANDLE,C.POINTER(Entry)], W.BOOL)
    close = bind("CloseHandle", [W.HANDLE], W.BOOL)
    times = bind("GetSystemTimes", [C.POINTER(W.FILETIME)]*3, W.BOOL)
    proc_times = bind("GetProcessTimes", [W.HANDLE]+[C.POINTER(W.FILETIME)]*4, W.BOOL)
    def ticks(f): return f.dwHighDateTime << 32 | f.dwLowDateTime

    def read():
        handle = snap(2, 0)  # TH32CS_SNAPPROCESS
        if handle == C.c_void_p(-1).value:
            raise C.WinError(C.get_last_error())
        procs = {}
        try:
            e = Entry()
            e.size = C.sizeof(e)
            if not first(handle, C.byref(e)):
                raise C.WinError(C.get_last_error())
            while True:
                procs[e.pid] = (e.name,e.parent)
                if not nxt(handle, C.byref(e)):
                    if C.get_last_error() != 18:  # ERROR_NO_MORE_FILES
                        raise C.WinError(C.get_last_error())
                    break
        finally:
            close(handle)
        system = [W.FILETIME() for _ in range(3)]
        own = [W.FILETIME() for _ in range(4)]
        if not times(*(C.byref(f) for f in system)) or not proc_times(-1, *(C.byref(f) for f in own)):
            raise C.WinError(C.get_last_error())
        idle,kernel,user = map(ticks, system)
        return dict(ns=time.monotonic_ns(), total=kernel+user, idle=idle,
                    own=ticks(own[2])+ticks(own[3]), builders=contenders(procs, os.getpid(), pid))
    return read
