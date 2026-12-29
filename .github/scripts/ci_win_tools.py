#!/usr/bin/env python3
"""CI-only Windows build helpers (isolated from local scripts/build-*-manual.bat).

Subcommands:
  fetch-wintun <dest_dir>
      Download the official signed Wintun 0.14.1 ZIP, verify the published ZIP
      SHA256 and the extracted amd64 DLL SHA256, then write <dest_dir>/wintun.dll.

  verify <zip_path> <stage_dir>
      Verify the CI Windows distribution archive: exact entry list, PE subsystem,
      PE resource table (HD icon only on govpn-desktop.exe), and wintun.dll hash.
"""

import hashlib
import io
import os
import struct
import sys
import time
import urllib.request
import zipfile

WINTUN_URL = "https://www.wintun.net/builds/wintun-0.14.1.zip"
WINTUN_ZIP_SHA256 = "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51"
WINTUN_DLL_SHA256 = "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce"
WINTUN_DLL_ENTRY = "wintun/bin/amd64/wintun.dll"

EXPECTED_ENTRIES = {
    "govpn-desktop.exe",
    "govpn-ui.exe",
    "govpn.exe",
    "wintun.dll",
    "README-Windows.txt",
    "README-Desktop.md",
}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def fetch_wintun(dest_dir: str) -> int:
    os.makedirs(dest_dir, exist_ok=True)
    raw = None
    last_err = None
    for attempt in range(1, 4):
        try:
            req = urllib.request.Request(WINTUN_URL, headers={"User-Agent": "govpn-ci/1.0"})
            with urllib.request.urlopen(req, timeout=120) as resp:
                raw = resp.read()
            break
        except Exception as exc:  # noqa: BLE001 - CI network retry
            last_err = exc
            print("      download attempt %d failed: %s" % (attempt, exc), flush=True)
            time.sleep(2 * attempt)
    if raw is None:
        print("[ERROR] cannot download %s: %s" % (WINTUN_URL, last_err), file=sys.stderr)
        return 1

    got_zip = sha256_bytes(raw)
    print("      Wintun zip sha256=%s (%d bytes)" % (got_zip, len(raw)), flush=True)
    if got_zip != WINTUN_ZIP_SHA256:
        print("[ERROR] Wintun ZIP SHA256 mismatch: expected %s" % WINTUN_ZIP_SHA256, file=sys.stderr)
        return 1

    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            dll = archive.read(WINTUN_DLL_ENTRY)
    except Exception as exc:  # noqa: BLE001
        print("[ERROR] cannot extract %s: %s" % (WINTUN_DLL_ENTRY, exc), file=sys.stderr)
        return 1

    got_dll = sha256_bytes(dll)
    print("      wintun.dll sha256=%s (%d bytes)" % (got_dll, len(dll)), flush=True)
    if got_dll != WINTUN_DLL_SHA256:
        print("[ERROR] wintun.dll SHA256 mismatch: expected %s" % WINTUN_DLL_SHA256, file=sys.stderr)
        return 1

    out = os.path.join(dest_dir, "wintun.dll")
    with open(out, "wb") as fh:
        fh.write(dll)
    print("      extracted -> %s" % out, flush=True)
    return 0


def pe_info(data: bytes):
    """Return (subsystem, resource_rva) for a PE32+ executable."""
    if data[:2] != b"MZ":
        return None
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe:pe + 4] != b"PE\0\0":
        return None
    opt = pe + 24
    magic = struct.unpack_from("<H", data, opt)[0]
    if magic != 0x20B:  # PE32+
        return None
    subsystem = struct.unpack_from("<H", data, opt + 68)[0]
    dd = opt + 112  # PE32+ DataDirectory
    resource_rva = struct.unpack_from("<I", data, dd + 16)[0]
    return subsystem, resource_rva


def verify(zip_path: str, stage_dir: str) -> int:
    if not os.path.isfile(zip_path):
        print("[ERROR] missing archive: %s" % zip_path, file=sys.stderr)
        return 1
    with open(zip_path, "rb") as fh:
        archive_bytes = fh.read()
    print("      zip sha256=%s (%d bytes)" % (sha256_bytes(archive_bytes), len(archive_bytes)), flush=True)

    with zipfile.ZipFile(io.BytesIO(archive_bytes)) as archive:
        names = set(archive.namelist())
        if names != EXPECTED_ENTRIES:
            print("[ERROR] archive entries mismatch: extra=%s missing=%s" % (
                sorted(names - EXPECTED_ENTRIES), sorted(EXPECTED_ENTRIES - names)), file=sys.stderr)
            return 1
        for name in sorted(names):
            print("      %-24s %10d" % (name, archive.getinfo(name).file_size))

        expectations = {
            "govpn-desktop.exe": (2, True),
            "govpn-ui.exe": (2, False),
            "govpn.exe": (3, False),
        }
        for name, (want_subsystem, want_icon) in expectations.items():
            info = pe_info(archive.read(name))
            if info is None:
                print("[ERROR] %s is not a PE32+ executable" % name, file=sys.stderr)
                return 1
            subsystem, resource_rva = info
            has_icon = resource_rva != 0
            print("      %s: Subsystem=%d rsrc_rva=0x%x" % (name, subsystem, resource_rva), flush=True)
            if subsystem != want_subsystem or has_icon != want_icon:
                print("[ERROR] %s expected Subsystem=%d icon=%s" % (
                    name, want_subsystem, want_icon), file=sys.stderr)
                return 1

        dll_hash = sha256_bytes(archive.read("wintun.dll"))
        if dll_hash != WINTUN_DLL_SHA256:
            print("[ERROR] archive wintun.dll SHA256 mismatch: %s" % dll_hash, file=sys.stderr)
            return 1
        print("      wintun.dll signature hash OK", flush=True)

    # Cross-check the staged intermediate files before cleanup.
    for name in EXPECTED_ENTRIES:
        path = os.path.join(stage_dir, name)
        if not os.path.isfile(path):
            print("[ERROR] missing staged file: %s" % path, file=sys.stderr)
            return 1
    return 0


def main() -> int:
    if len(sys.argv) < 2:
        print(__doc__, file=sys.stderr)
        return 2
    cmd = sys.argv[1]
    if cmd == "fetch-wintun" and len(sys.argv) == 3:
        return fetch_wintun(sys.argv[2])
    if cmd == "verify" and len(sys.argv) == 4:
        return verify(sys.argv[2], sys.argv[3])
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
