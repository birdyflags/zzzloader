import os
import sys
import json
import time
import hashlib
import requests
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from config import Config
from loader.environment import (
    get_hwid, is_debugger_present, detect_vm, detect_sandbox,
    scan_suspicious_processes, prevent_dump, verify_integrity
)


TOKEN_CACHE = Path.home() / ".secureloader" / "session.dat"
MAX_RETRIES = 3
REQUEST_TIMEOUT = 15


class LoaderClient:
    """
    Main client that ties together the environment checks and server
    communication. Handles the full lifecycle: security checks -> auth
    -> session management -> script delivery.
    """

    def __init__(self, api_url: str = None):
        self.api_url = (api_url or Config.API_BASE_URL).rstrip("/")
        self.hwid = get_hwid()
        self.session = requests.Session()
        self.session.headers.update({
            "Content-Type": "application/json",
            "User-Agent": "SecureLoader/1.0"
        })
        self._token = None
        self._key = None

    def run_security_checks(self) -> tuple[bool, str]:
        """
        Run all environment checks before even touching the network.
        Returns (passed, reason) so the caller can decide how to handle
        failures.
        """
        if is_debugger_present():
            return False, "debugger detected"

        if detect_vm():
            return False, "virtual machine detected"

        if detect_sandbox():
            return False, "sandbox environment detected"

        suspicious = scan_suspicious_processes()
        if suspicious:
            return False, f"analysis tools detected: {', '.join(suspicious)}"

        prevent_dump()
        return True, "all checks passed"

    def redeem(self, key: str) -> tuple[bool, str]:
        """
        First-time activation. Binds the key to this machines hwid.
        Stores the token locally on success so subsequent launches
        can skip straight to validation.
        """
        self._key = key.strip().upper()
        payload = {"key": self._key, "hwid": self.hwid}

        resp = self._post("/api/v1/redeem", payload)
        if resp is None:
            return False, "Server unreachable"

        if resp.status_code == 200:
            data = resp.json()
            self._token = data["token"]
            self._save_session()
            return True, "Key redeemed successfully"

        error = resp.json().get("error", "Unknown error")
        return False, error

    def validate(self, key: str = None) -> tuple[bool, str]:
        """
        Check if a previously redeemed key is still valid for this
        machine. Falls back to cached session data if no key is provided.
        """
        if key:
            self._key = key.strip().upper()
        elif not self._key:
            cached = self._load_session()
            if not cached:
                return False, "No session found. Please redeem a key first."

        payload = {"key": self._key, "hwid": self.hwid}
        resp = self._post("/api/v1/validate", payload)
        if resp is None:
            return False, "Server unreachable"

        if resp.status_code == 200:
            data = resp.json()
            self._token = data["token"]
            self._save_session()
            return True, "Session valid"

        error = resp.json().get("error", "Unknown error")
        return False, error

    def heartbeat(self) -> tuple[bool, str]:
        if not self._token:
            return False, "No active session"

        resp = self._post("/api/v1/heartbeat", {"token": self._token})
        if resp is None:
            return False, "Server unreachable"

        if resp.status_code == 200:
            return True, "Session alive"

        return False, resp.json().get("error", "Heartbeat failed")

    def _post(self, endpoint: str, data: dict, retries: int = MAX_RETRIES):
        url = f"{self.api_url}{endpoint}"
        for attempt in range(retries):
            try:
                resp = self.session.post(url, json=data, timeout=REQUEST_TIMEOUT)
                return resp
            except requests.exceptions.ConnectionError:
                if attempt < retries - 1:
                    time.sleep(2 ** attempt)  # exponential backoff
                continue
            except requests.exceptions.Timeout:
                continue
            except Exception:
                break
        return None

    def _save_session(self):
        """
        Persist the current session to disk so we can resume on next
        launch without re-authenticating. File is just json, nothing
        fancy -- security comes from the token itself being encrypted
        and hwid-bound.
        """
        TOKEN_CACHE.parent.mkdir(parents=True, exist_ok=True)
        data = {"key": self._key, "token": self._token, "ts": int(time.time())}
        TOKEN_CACHE.write_text(json.dumps(data))

    def _load_session(self) -> bool:
        if not TOKEN_CACHE.exists():
            return False
        try:
            data = json.loads(TOKEN_CACHE.read_text())
            self._key = data.get("key")
            self._token = data.get("token")
            return bool(self._key)
        except Exception:
            return False


def main():
    print("=" * 50)
    print("  Secure Loader v1.0")
    print("=" * 50)
    print()

    client = LoaderClient()

    # security sweep
    print("[*] Running environment checks...")
    passed, reason = client.run_security_checks()
    if not passed:
        print(f"[!] Security check failed: {reason}")
        print("[!] Loader cannot continue in this environment.")
        input("Press Enter to exit...")
        sys.exit(1)
    print("[+] Environment is clean")
    print()

    # try resuming an existing session
    print("[*] Checking for existing session...")
    valid, msg = client.validate()
    if valid:
        print(f"[+] {msg}")
        print("[+] Access granted. Loading script...")
        # script delivery would happen here
        input("Press Enter to exit...")
        return

    # no valid session, ask for key
    print("[-] No valid session found")
    print()
    key = input("[?] Enter your license key: ").strip()
    if not key:
        print("[!] No key provided. Exiting.")
        sys.exit(1)

    # try redeeming
    print("[*] Redeeming key...")
    success, msg = client.redeem(key)
    if not success:
        # might already be redeemed on this device, try validating
        print(f"[-] {msg}")
        print("[*] Attempting validation...")
        success, msg = client.validate(key)

    if success:
        print(f"[+] {msg}")
        print("[+] Access granted. Loading script...")
        # script delivery would happen here
    else:
        print(f"[!] Authentication failed: {msg}")
        print("[!] Please check your key and try again.")

    input("Press Enter to exit...")


if __name__ == "__main__":
    main()
