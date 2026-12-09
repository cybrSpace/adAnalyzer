"""Private Windows process containment for a disposable CI pilot.

Only the controller owns the unnamed job handle. CreateProcessW associates the
suspended child atomically via STARTUPINFOEX, before user code can execute.
"""

from __future__ import annotations

from contextlib import contextmanager
import ctypes
from functools import cmp_to_key, lru_cache
import math
import os
from pathlib import Path
import subprocess
import time


ACTIVE_PROCESS_LIMIT = 48
_LIMIT_ACTIVE_PROCESS = 0x00000008
_LIMIT_KILL_ON_CLOSE = 0x00002000
_LIMIT_FLAGS = _LIMIT_ACTIVE_PROCESS | _LIMIT_KILL_ON_CLOSE
_JOB_BASIC_ACCOUNTING = 1
_JOB_EXTENDED_LIMITS = 9
_ATTR_HANDLE_LIST = 0x00020002
_ATTR_JOB_LIST = 0x0002000D
_CREATE_SUSPENDED = 0x00000004
_CREATE_UNICODE_ENVIRONMENT = 0x00000400
_EXTENDED_STARTUPINFO_PRESENT = 0x00080000
_STARTF_USESTDHANDLES = 0x00000100
_HANDLE_FLAG_INHERIT = 0x00000001
_DUPLICATE_SAME_ACCESS = 0x00000002
_ERROR_INSUFFICIENT_BUFFER = 122
_ERROR_CANCELLED = 1223
_WAIT_OBJECT_0 = 0
_WAIT_TIMEOUT = 258
_DWORD_MAX = 0xFFFFFFFF

_DWORD = ctypes.c_uint32
_BOOL = ctypes.c_int32
_HANDLE = ctypes.c_void_p
_SIZE_T = ctypes.c_size_t


class _StartupInfo(ctypes.Structure):
    _fields_ = [
        ("cb", _DWORD),
        ("lpReserved", ctypes.c_void_p),
        ("lpDesktop", ctypes.c_void_p),
        ("lpTitle", ctypes.c_void_p),
        ("dwX", _DWORD),
        ("dwY", _DWORD),
        ("dwXSize", _DWORD),
        ("dwYSize", _DWORD),
        ("dwXCountChars", _DWORD),
        ("dwYCountChars", _DWORD),
        ("dwFillAttribute", _DWORD),
        ("dwFlags", _DWORD),
        ("wShowWindow", ctypes.c_uint16),
        ("cbReserved2", ctypes.c_uint16),
        ("lpReserved2", ctypes.c_void_p),
        ("hStdInput", _HANDLE),
        ("hStdOutput", _HANDLE),
        ("hStdError", _HANDLE),
    ]


class _StartupInfoEx(ctypes.Structure):
    _fields_ = [
        ("StartupInfo", _StartupInfo),
        ("lpAttributeList", ctypes.c_void_p),
    ]


class _ProcessInformation(ctypes.Structure):
    _fields_ = [
        ("hProcess", _HANDLE),
        ("hThread", _HANDLE),
        ("dwProcessId", _DWORD),
        ("dwThreadId", _DWORD),
    ]


class _BasicLimits(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", ctypes.c_int64),
        ("PerJobUserTimeLimit", ctypes.c_int64),
        ("LimitFlags", _DWORD),
        ("MinimumWorkingSetSize", _SIZE_T),
        ("MaximumWorkingSetSize", _SIZE_T),
        ("ActiveProcessLimit", _DWORD),
        ("Affinity", _SIZE_T),
        ("PriorityClass", _DWORD),
        ("SchedulingClass", _DWORD),
    ]


class _IoCounters(ctypes.Structure):
    _fields_ = [
        ("ReadOperationCount", ctypes.c_uint64),
        ("WriteOperationCount", ctypes.c_uint64),
        ("OtherOperationCount", ctypes.c_uint64),
        ("ReadTransferCount", ctypes.c_uint64),
        ("WriteTransferCount", ctypes.c_uint64),
        ("OtherTransferCount", ctypes.c_uint64),
    ]


class _ExtendedLimits(ctypes.Structure):
    _fields_ = [
        ("BasicLimitInformation", _BasicLimits),
        ("IoInfo", _IoCounters),
        ("ProcessMemoryLimit", _SIZE_T),
        ("JobMemoryLimit", _SIZE_T),
        ("PeakProcessMemoryUsed", _SIZE_T),
        ("PeakJobMemoryUsed", _SIZE_T),
    ]


class _Accounting(ctypes.Structure):
    _fields_ = [
        ("TotalUserTime", ctypes.c_int64),
        ("TotalKernelTime", ctypes.c_int64),
        ("ThisPeriodTotalUserTime", ctypes.c_int64),
        ("ThisPeriodTotalKernelTime", ctypes.c_int64),
        ("TotalPageFaultCount", _DWORD),
        ("TotalProcesses", _DWORD),
        ("ActiveProcesses", _DWORD),
        ("TotalTerminatedProcesses", _DWORD),
    ]


class Win32CallError(OSError):
    """A failing Win32 primitive and its original numerical error."""

    def __init__(self, operation: str, code: int):
        message = ctypes.FormatError(code).strip()
        super().__init__(None, f"{operation}: {message}", None, code)
        self.operation = operation
        self.winerror = code


def _last_error(operation):
    return Win32CallError(operation, ctypes.get_last_error())


def _require_success(success, operation):
    if not success:
        raise _last_error(operation)


def _assert_x64_layout():
    expected_sizes = (
        (_StartupInfo, 104),
        (_StartupInfoEx, 112),
        (_ProcessInformation, 24),
        (_BasicLimits, 64),
        (_IoCounters, 48),
        (_ExtendedLimits, 144),
        (_Accounting, 48),
    )
    expected_offsets = (
        (_StartupInfo.hStdInput, 80),
        (_StartupInfoEx.lpAttributeList, 104),
        (_ProcessInformation.dwProcessId, 16),
        (_BasicLimits.ActiveProcessLimit, 40),
        (_BasicLimits.Affinity, 48),
        (_ExtendedLimits.ProcessMemoryLimit, 112),
        (_Accounting.ActiveProcesses, 40),
    )
    if (
        ctypes.sizeof(_HANDLE) != 8
        or any(ctypes.sizeof(kind) != size for kind, size in expected_sizes)
        or any(field.offset != offset for field, offset in expected_offsets)
    ):
        raise OSError("The Windows x64 Job Object structure layout differs from the supported ABI.")


@lru_cache(maxsize=1)
def _api():
    if os.name != "nt":
        raise OSError("Windows Job Object containment requires Windows.")
    _assert_x64_layout()
    if ctypes.sizeof(ctypes.c_wchar) != 2:
        raise OSError("This process cannot construct Win32 UTF-16 strings.")
    kernel = ctypes.WinDLL("kernel32.dll", use_last_error=True)
    pointer = ctypes.POINTER
    void = ctypes.c_void_p
    string = ctypes.c_wchar_p
    declarations = (
        ("CreateJobObjectW", _HANDLE, (void, string)),
        ("SetInformationJobObject", _BOOL, (_HANDLE, _DWORD, void, _DWORD)),
        ("QueryInformationJobObject", _BOOL, (_HANDLE, _DWORD, void, _DWORD, pointer(_DWORD))),
        ("TerminateJobObject", _BOOL, (_HANDLE, _DWORD)),
        ("TerminateProcess", _BOOL, (_HANDLE, _DWORD)),
        ("CloseHandle", _BOOL, (_HANDLE,)),
        ("GetHandleInformation", _BOOL, (_HANDLE, pointer(_DWORD))),
        ("GetCurrentProcess", _HANDLE, ()),
        ("IsProcessInJob", _BOOL, (_HANDLE, _HANDLE, pointer(_BOOL))),
        ("DuplicateHandle", _BOOL, (_HANDLE, _HANDLE, _HANDLE, pointer(_HANDLE), _DWORD, _BOOL, _DWORD)),
        ("InitializeProcThreadAttributeList", _BOOL, (void, _DWORD, _DWORD, pointer(_SIZE_T))),
        ("UpdateProcThreadAttribute", _BOOL, (void, _DWORD, _SIZE_T, void, _SIZE_T, void, void)),
        ("DeleteProcThreadAttributeList", None, (void,)),
        ("CompareStringOrdinal", ctypes.c_int32, (string, ctypes.c_int32, string, ctypes.c_int32, _BOOL)),
        ("CreateProcessW", _BOOL, (
            string, pointer(ctypes.c_wchar), void, void, _BOOL, _DWORD, void, string,
            pointer(_StartupInfoEx), pointer(_ProcessInformation),
        )),
        ("ResumeThread", _DWORD, (_HANDLE,)),
        ("WaitForSingleObject", _DWORD, (_HANDLE, _DWORD)),
        ("GetExitCodeProcess", _BOOL, (_HANDLE, pointer(_DWORD))),
    )
    for name, output, arguments in declarations:
        call = getattr(kernel, name)
        call.restype = output
        call.argtypes = arguments
    return kernel


def _environment_text(env, compare):
    for key, value in env.items():
        if not isinstance(key, str) or not isinstance(value, str):
            raise TypeError("The child environment must contain string names and values.")
        if not key or "=" in key or "\0" in key or "\0" in value:
            raise ValueError("Invalid child environment entry.")
    names = sorted(env, key=cmp_to_key(compare))
    if any(compare(left, right) == 0 for left, right in zip(names, names[1:])):
        raise ValueError("Duplicate case-insensitive child environment name.")
    return "\0".join(f"{name}={env[name]}" for name in names) + "\0\0"


def _child_environment(api, env):
    def compare(left, right):
        result = api.CompareStringOrdinal(left, -1, right, -1, True)
        _require_success(result, "CompareStringOrdinal")
        return result - 2

    block = _environment_text(env, compare)
    return ctypes.create_string_buffer(block.encode("utf-16-le", errors="surrogatepass"))


def _cleanup_errors(primary, pending):
    if not pending:
        return
    if primary is None:
        primary = pending.pop(0)
        should_raise = True
    else:
        should_raise = False
    primary.cleanup_errors = [*getattr(primary, "cleanup_errors", ()), *pending]
    if hasattr(primary, "add_note"):
        for error in pending:
            primary.add_note(f"Containment cleanup: {error}")
    if should_raise:
        raise primary


def _close_handle(api, handle):
    _require_success(api.CloseHandle(handle), "CloseHandle")


@contextmanager
def _child_stdio(api, stdout, stderr):
    import msvcrt

    files = []
    child_handles = []
    primary = None
    try:
        for path, mode in ((Path(os.devnull), "rb"), (stdout, "xb"), (stderr, "xb")):
            source = path.open(mode, buffering=0)
            files.append(source)
            destination = _HANDLE()
            process = api.GetCurrentProcess()
            _require_success(api.DuplicateHandle(
                process, msvcrt.get_osfhandle(source.fileno()), process, ctypes.byref(destination),
                0, True, _DUPLICATE_SAME_ACCESS,
            ), "DuplicateHandle(standard stream)")
            child_handles.append(destination.value)
        yield child_handles
    except BaseException as error:
        primary = error
        raise
    finally:
        pending = []
        for handle in reversed(child_handles):
            try:
                _close_handle(api, handle)
            except OSError as error:
                pending.append(error)
        for file in reversed(files):
            try:
                file.close()
            except OSError as error:
                pending.append(error)
        _cleanup_errors(primary, pending)


@contextmanager
def _attributes(api, job, stdio):
    size = _SIZE_T()
    success = api.InitializeProcThreadAttributeList(None, 2, 0, ctypes.byref(size))
    if success:
        raise RuntimeError("The attribute-list sizing call unexpectedly succeeded.")
    error = ctypes.get_last_error()
    if error != _ERROR_INSUFFICIENT_BUFFER or not size.value:
        raise Win32CallError("InitializeProcThreadAttributeList(size)", error)

    alignment = ctypes.sizeof(_SIZE_T)
    storage = (_SIZE_T * ((size.value + alignment - 1) // alignment))()
    address = ctypes.cast(storage, ctypes.c_void_p)
    # The two arrays must outlive the opaque attribute list.
    jobs = (_HANDLE * 1)(job)
    handles = (_HANDLE * len(stdio))(*stdio)
    _require_success(api.InitializeProcThreadAttributeList(
        address, 2, 0, ctypes.byref(size),
    ), "InitializeProcThreadAttributeList")
    try:
        _require_success(api.UpdateProcThreadAttribute(
            address, 0, _ATTR_JOB_LIST, jobs, ctypes.sizeof(jobs), None, None,
        ), "UpdateProcThreadAttribute(JOB_LIST)")
        _require_success(api.UpdateProcThreadAttribute(
            address, 0, _ATTR_HANDLE_LIST, handles, ctypes.sizeof(handles), None, None,
        ), "UpdateProcThreadAttribute(HANDLE_LIST)")
        yield address
    finally:
        api.DeleteProcThreadAttributeList(address)


class PreparedJob:
    """An owned suspended process and its job. Call stop to verify drainage."""

    def __init__(self, command: list[str], cwd: Path, env: dict[str, str], stdout: Path, stderr: Path):
        self._kernel = _api()
        if not command or any(not isinstance(arg, str) or "\0" in arg for arg in command):
            raise ValueError("An explicit command without embedded nulls is required.")
        if not Path(command[0]).is_absolute() or not cwd.is_absolute():
            raise ValueError("The executable and child working directory must be absolute.")
        if stdout == stderr:
            raise ValueError("Use separate standard output and error files.")

        self._job = None
        self._process = _ProcessInformation()
        self._exit_code = None
        self._resumed = False
        self._stop_requested = False
        self._closed = False
        try:
            self._job = self._kernel.CreateJobObjectW(None, None)
            _require_success(self._job, "CreateJobObjectW")
            flags = _DWORD()
            _require_success(self._kernel.GetHandleInformation(
                self._job, ctypes.byref(flags),
            ), "GetHandleInformation(job)")
            if flags.value & _HANDLE_FLAG_INHERIT:
                raise RuntimeError("The controller's Job Object handle must not be inheritable.")

            limits = _ExtendedLimits()
            limits.BasicLimitInformation.LimitFlags = _LIMIT_FLAGS
            limits.BasicLimitInformation.ActiveProcessLimit = ACTIVE_PROCESS_LIMIT
            _require_success(self._kernel.SetInformationJobObject(
                self._job, _JOB_EXTENDED_LIMITS, ctypes.byref(limits), ctypes.sizeof(limits),
            ), "SetInformationJobObject(extended limits)")
            expected = {"limitFlags": _LIMIT_FLAGS, "activeProcessLimit": ACTIVE_PROCESS_LIMIT}
            if self.limit_configuration() != expected:
                raise RuntimeError("The active-process and kill-on-close limits could not be verified.")

            command_line = ctypes.create_unicode_buffer(subprocess.list2cmdline(command))
            environment = _child_environment(self._kernel, env)
            with _child_stdio(self._kernel, stdout, stderr) as streams:
                with _attributes(self._kernel, self._job, streams) as attributes:
                    startup = _StartupInfoEx()
                    startup.StartupInfo.cb = ctypes.sizeof(startup)
                    startup.StartupInfo.dwFlags = _STARTF_USESTDHANDLES
                    startup.StartupInfo.hStdInput = streams[0]
                    startup.StartupInfo.hStdOutput = streams[1]
                    startup.StartupInfo.hStdError = streams[2]
                    startup.lpAttributeList = attributes
                    flags = _CREATE_SUSPENDED | _CREATE_UNICODE_ENVIRONMENT | _EXTENDED_STARTUPINFO_PRESENT
                    created = self._kernel.CreateProcessW(
                        command[0], command_line, None, None, True, flags,
                        environment, str(cwd), ctypes.byref(startup), ctypes.byref(self._process),
                    )
                    if not created:
                        error = _last_error("CreateProcessW")
                        self._process = _ProcessInformation()
                        raise error
            contained = _BOOL()
            _require_success(self._kernel.IsProcessInJob(
                self._process.hProcess, self._job, ctypes.byref(contained),
            ), "IsProcessInJob")
            if not contained.value or self.active_count() != 1:
                raise RuntimeError("The suspended root could not be verified in its owning Job Object.")
        except BaseException as error:
            pending = []
            try:
                if self._process.hProcess:
                    self._abort_suspended_root()
            except OSError as cleanup:
                pending.append(cleanup)
            try:
                self.close()
            except OSError as cleanup:
                pending.append(cleanup)
            _cleanup_errors(error, pending)
            raise

    def _abort_suspended_root(self):
        handle = self._process.hProcess
        state = self._kernel.WaitForSingleObject(handle, 0)
        if state == _WAIT_OBJECT_0:
            return
        if state != _WAIT_TIMEOUT:
            raise _last_error("WaitForSingleObject(aborted root)")
        _require_success(self._kernel.TerminateProcess(
            handle, _ERROR_CANCELLED,
        ), "TerminateProcess(aborted root)")
        state = self._kernel.WaitForSingleObject(handle, 2000)
        if state == _WAIT_TIMEOUT:
            raise TimeoutError("The aborted root did not exit within two seconds.")
        if state != _WAIT_OBJECT_0:
            raise _last_error("WaitForSingleObject(aborted root)")

    @property
    def pid(self):
        return self._process.dwProcessId

    def _require_open(self):
        if self._closed:
            raise RuntimeError("The prepared job is closed.")

    def _query(self, kind, value, description):
        self._require_open()
        _require_success(self._kernel.QueryInformationJobObject(
            self._job, kind, ctypes.byref(value), ctypes.sizeof(value), None,
        ), f"QueryInformationJobObject({description})")
        return value

    def limit_configuration(self):
        limits = self._query(_JOB_EXTENDED_LIMITS, _ExtendedLimits(), "extended limits").BasicLimitInformation
        return {"limitFlags": limits.LimitFlags, "activeProcessLimit": limits.ActiveProcessLimit}

    def accounting(self):
        counters = self._query(_JOB_BASIC_ACCOUNTING, _Accounting(), "basic accounting")
        return {
            "activeProcesses": counters.ActiveProcesses,
            "totalProcesses": counters.TotalProcesses,
            "terminatedForLimits": counters.TotalTerminatedProcesses,
        }

    def active_count(self) -> int:
        return self.accounting()["activeProcesses"]

    def _release_process_handle(self, field):
        handle = getattr(self._process, field)
        if handle:
            _close_handle(self._kernel, handle)
            setattr(self._process, field, None)

    def resume(self):
        self._require_open()
        if self._resumed or self._stop_requested or not self._process.hThread:
            raise RuntimeError("Only an unstopped, suspended job can be resumed.")
        previous = self._kernel.ResumeThread(self._process.hThread)
        if previous == _DWORD_MAX:
            raise _last_error("ResumeThread")
        if previous != 1:
            raise RuntimeError(f"Unexpected original suspend count: {previous}.")
        self._resumed = True
        self._release_process_handle("hThread")

    def poll(self) -> int | None:
        self._require_open()
        if self._exit_code is not None:
            return self._exit_code
        status = self._kernel.WaitForSingleObject(self._process.hProcess, 0)
        if status == _WAIT_TIMEOUT:
            return None
        if status != _WAIT_OBJECT_0:
            if status == _DWORD_MAX:
                raise _last_error("WaitForSingleObject(process)")
            raise RuntimeError(f"Unexpected process wait status: {status}.")
        self._release_process_handle("hThread")
        code = _DWORD()
        _require_success(self._kernel.GetExitCodeProcess(
            self._process.hProcess, ctypes.byref(code),
        ), "GetExitCodeProcess")
        self._release_process_handle("hProcess")
        self._exit_code = code.value
        return self._exit_code

    def stop(self, timeout: float) -> bool:
        """Terminate this job and poll for settled drainage within the wait budget."""
        self._require_open()
        if not math.isfinite(timeout) or timeout < 0:
            raise ValueError("The cleanup timeout must be finite and nonnegative.")
        deadline = time.monotonic() + timeout
        self._stop_requested = True
        if self.active_count():
            _require_success(self._kernel.TerminateJobObject(
                self._job, _ERROR_CANCELLED,
            ), "TerminateJobObject")
        while True:
            exited = self.poll() is not None
            if exited and self.active_count() == 0:
                return True
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            time.sleep(min(remaining, 0.02))

    def close(self):
        """Release ownership. Closing the last job handle kills any remaining tree."""
        self._closed = True
        pending = []
        if self._job:
            try:
                _close_handle(self._kernel, self._job)
            except OSError as error:
                pending.append(error)
            else:
                self._job = None
        for field in ("hThread", "hProcess"):
            try:
                self._release_process_handle(field)
            except OSError as error:
                pending.append(error)
        _cleanup_errors(None, pending)

    def __enter__(self):
        self._require_open()
        return self

    def __exit__(self, kind, error, traceback):
        try:
            self.close()
        except OSError as cleanup:
            if error is None:
                raise
            _cleanup_errors(error, [cleanup])
        return False
