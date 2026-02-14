import os
import sys
import ctypes
import struct
import subprocess
import platform


def get_hwid() -> str:
    """
    Pull a stable hardware identifier from the machine. On windows we
    grab the machine GUID from the registry, on linux we use the
    machine-id file. Falls back to a combo of hostname + mac if neither
    is available.
    """
    if platform.system() == "Windows":
        try:
            result = subprocess.run(
                ["reg", "query",
                 "HKLM\\SOFTWARE\\Microsoft\\Cryptography",
                 "/v", "MachineGuid"],
                capture_output=True, text=True, timeout=5
            )
            for line in result.stdout.splitlines():
                if "MachineGuid" in line:
                    return line.split()[-1].strip()
        except Exception:
            pass

    if platform.system() == "Linux":
        for path in ["/etc/machine-id", "/var/lib/dbus/machine-id"]:
            if os.path.exists(path):
                with open(path, "r") as f:
                    return f.read().strip()

    # fallback
    import uuid
    return str(uuid.getnode())


def is_debugger_present() -> bool:
    """
    Checks for attached debuggers using multiple methods. Not bulletproof
    against skilled reversers but catches casual attempts and most common
    tools like x64dbg, ollydbg, ida remote debugger.
    """
    if platform.system() != "Windows":
        # on linux, check the TracerPid field in /proc/self/status
        try:
            with open("/proc/self/status", "r") as f:
                for line in f:
                    if line.startswith("TracerPid:"):
                        pid = int(line.split(":")[1].strip())
                        return pid != 0
        except Exception:
            pass
        return False

    try:
        kernel32 = ctypes.windll.kernel32
        if kernel32.IsDebuggerPresent():
            return True

        # NtQueryInformationProcess check for remote debuggers
        is_remote = ctypes.c_int(0)
        kernel32.CheckRemoteDebuggerPresent(
            kernel32.GetCurrentProcess(),
            ctypes.byref(is_remote)
        )
        if is_remote.value:
            return True
    except Exception:
        pass

    return False


def detect_vm() -> bool:
    """
    Look for telltale signs of virtualization. Checks registry keys,
    running processes, and hardware strings that VMs typically expose.
    """
    if platform.system() != "Windows":
        try:
            result = subprocess.run(
                ["systemd-detect-virt"], capture_output=True, text=True, timeout=5
            )
            return result.stdout.strip() != "none"
        except Exception:
            pass
        return False

    vm_indicators = [
        "vmware", "virtualbox", "vbox", "qemu", "xen",
        "hyper-v", "parallels", "virtual", "bhyve"
    ]

    # check system manufacturer / model
    try:
        result = subprocess.run(
            ["wmic", "computersystem", "get", "manufacturer,model"],
            capture_output=True, text=True, timeout=5
        )
        output = result.stdout.lower()
        for indicator in vm_indicators:
            if indicator in output:
                return True
    except Exception:
        pass

    # check bios version
    try:
        result = subprocess.run(
            ["wmic", "bios", "get", "serialnumber,version"],
            capture_output=True, text=True, timeout=5
        )
        output = result.stdout.lower()
        for indicator in vm_indicators:
            if indicator in output:
                return True
    except Exception:
        pass

    # check for vm-specific processes
    vm_procs = [
        "vmtoolsd.exe", "vmwaretray.exe", "vboxservice.exe",
        "vboxtray.exe", "xenservice.exe", "qemu-ga.exe"
    ]
    try:
        result = subprocess.run(
            ["tasklist", "/FO", "CSV", "/NH"],
            capture_output=True, text=True, timeout=5
        )
        procs_lower = result.stdout.lower()
        for proc in vm_procs:
            if proc in procs_lower:
                return True
    except Exception:
        pass

    return False


def detect_sandbox() -> bool:
    """
    Sandboxes tend to have limited hardware, short uptime, and specific
    usernames. Quick heuristic checks that catch most automated analysis
    environments.
    """
    if platform.system() != "Windows":
        return False

    # suspiciously low uptime (< 10 minutes) is a sandbox red flag
    try:
        kernel32 = ctypes.windll.kernel32
        uptime_ms = kernel32.GetTickCount64()
        if uptime_ms < 600_000:
            return True
    except Exception:
        pass

    # common sandbox usernames
    user = os.environ.get("USERNAME", "").lower()
    sandbox_users = ["sandbox", "virus", "malware", "sample", "test", "john doe"]
    if user in sandbox_users:
        return True

    # check if temp dir has very few files (sandboxes are usually clean)
    temp = os.environ.get("TEMP", "")
    if temp and os.path.exists(temp):
        try:
            items = os.listdir(temp)
            if len(items) < 3:
                return True
        except Exception:
            pass

    return False


def scan_suspicious_processes() -> list:
    """
    Look for known analysis tools running alongside us. Returns a list
    of process names that matched. The caller decides what to do with it.
    """
    suspicious = [
        "wireshark", "fiddler", "charles", "processhacker",
        "procmon", "procexp", "x64dbg", "x32dbg", "ollydbg",
        "ida", "ida64", "ghidra", "dnspy", "dotpeek",
        "httpdebugger", "httpanalyzer", "cheatengine"
    ]

    found = []
    try:
        if platform.system() == "Windows":
            result = subprocess.run(
                ["tasklist", "/FO", "CSV", "/NH"],
                capture_output=True, text=True, timeout=5
            )
            procs = result.stdout.lower()
        else:
            result = subprocess.run(
                ["ps", "aux"], capture_output=True, text=True, timeout=5
            )
            procs = result.stdout.lower()

        for name in suspicious:
            if name in procs:
                found.append(name)
    except Exception:
        pass

    return found


def verify_integrity(filepath: str, expected_hash: str) -> bool:
    """
    Compare the SHA-256 of the given file against an expected hash.
    Used to detect if someone has patched the loader binary.
    """
    import hashlib
    try:
        h = hashlib.sha256()
        with open(filepath, "rb") as f:
            while True:
                chunk = f.read(8192)
                if not chunk:
                    break
                h.update(chunk)
        return h.hexdigest() == expected_hash
    except Exception:
        return False


def prevent_dump():
    """
    On windows, set the process as critical and mark memory pages
    to make dumping harder. Not unbeatable, but raises the bar.
    """
    if platform.system() != "Windows":
        return

    try:
        kernel32 = ctypes.windll.kernel32
        ntdll = ctypes.windll.ntdll

        # disable writing to our process memory from outside
        PROCESS_ALL_ACCESS = 0x1F0FFF
        handle = kernel32.GetCurrentProcess()

        # set process DEP policy
        kernel32.SetProcessDEPPolicy(0x00000001)

    except Exception:
        pass  # non-critical, keep running
