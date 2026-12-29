#!/usr/bin/env python3
"""CI-only Windows build helpers (isolated from local scripts/build-*-manual.bat).

Subcommands:
  check-wintun <dll_path>
      Verify that the checked-in official signed Wintun 0.14.1 DLL has the
      expected SHA256 (no network download on every CI run).

  verify <zip_path> <stage_dir>
      Verify the CI Windows distribution archive: exact entry list, PE subsystem,
      PE resource table (HD icon only on govpn-desktop.exe), and wintun.dll hash.
"""

import hashlib
import io
import os
import struct
import sys
import zipfile

WINTUN_DLL_SHA256 = "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce"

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


def check_wintun(dll_path: str) -> int:
    try:
        with open(dll_path, "rb") as fh:
            data = fh.read()
    except OSError as exc:
        print("[ERROR] cannot read %s: %s" % (dll_path, exc), file=sys.stderr)
        return 1
    got = sha256_bytes(data)
    print("      wintun.dll sha256=%s (%d bytes)" % (got, len(data)), flush=True)
    if got != WINTUN_DLL_SHA256:
        print("[ERROR] wintun.dll SHA256 mismatch: expected %s" % WINTUN_DLL_SHA256, file=sys.stderr)
        return 1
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
    if cmd == "check-wintun" and len(sys.argv) == 3:
        return check_wintun(sys.argv[2])
    if cmd == "verify" and len(sys.argv) == 4:
        return verify(sys.argv[2], sys.argv[3])
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
