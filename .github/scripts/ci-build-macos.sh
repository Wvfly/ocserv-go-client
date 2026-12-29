#!/usr/bin/env bash
# CI-only macOS build for GitHub Actions (isolated from local manual scripts).
#
# Standard arm64/amd64 bundles + macOS 10.13 legacy amd64 bundle.
# The legacy step calls the repository's canonical legacy recipe
# desktop/scripts/build-macos-legacy.sh (NOT any scripts/build-*-manual.bat).
#
# Output: dist/ci/macos/ with 3 zips only.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
OUT="${ROOT}/dist/ci/macos"
STAGE="$(mktemp -d "${RUNNER_TEMP:-/tmp}/govpn-ci-macos-stage.XXXXXX")"

log() { printf '%s\n' "$*"; }
fail() { printf '[CI-MACOS ERROR] %s\n' "$*" >&2; exit 1; }

log '[CI-MACOS 1/6] Environment check'
command -v go >/dev/null 2>&1 || fail 'go not found on PATH'
command -v python3 >/dev/null 2>&1 || fail 'python3 not found on PATH'
go version

if [ -z "${GO122:-}" ]; then
  log '[CI-MACOS 2/6] Install Go 1.22.5 for macOS 10.13 legacy'
  go install golang.org/dl/go1.22.5@latest
  GO122="$(go env GOPATH)/bin/go1.22.5"
  GOTOOLCHAIN=local "${GO122}" download
fi
GOTOOLCHAIN=local "${GO122}" version

log '[CI-MACOS 3/6] Warm module cache for legacy Wails/purego patches'
go mod download github.com/wailsapp/wails/v3@v3.1.0
go mod download github.com/ebitengine/purego@v0.10.1

log '[CI-MACOS 4/6] Build standard macOS bundles (arm64 + amd64)'
mkdir -p "${OUT}"
for arch in arm64 amd64; do
  echo "==> darwin/${arch}"
  ARCH_STAGE="${STAGE}/${arch}"
  APP="${ARCH_STAGE}/govpn-desktop-${arch}.app"
  mkdir -p "${APP}/Contents/MacOS" "${APP}/Contents/Resources"
  (
    cd "${ROOT}/desktop"
    GOOS=darwin GOARCH="${arch}" CGO_ENABLED=0 \
      go build -trimpath -tags purego -o "${APP}/Contents/MacOS/govpn-desktop" .
  )
  (
    cd "${ROOT}"
    GOOS=darwin GOARCH="${arch}" CGO_ENABLED=0 \
      go build -trimpath -o "${APP}/Contents/MacOS/govpn" .
  )
  cp "${ROOT}/desktop/Info.plist" "${APP}/Contents/Info.plist"
  cp "${ROOT}/desktop/icon.icns" "${APP}/Contents/Resources/icon.icns"
  cp "${ROOT}/desktop/README.md" "${ARCH_STAGE}/README-Desktop.md"
  python3 - "${OUT}/govpn-desktop-macos-${arch}.zip" "${ARCH_STAGE}" <<'PY'
import os, sys, zipfile
zpath, root = sys.argv[1], sys.argv[2]
with zipfile.ZipFile(zpath, 'w', zipfile.ZIP_DEFLATED, compresslevel=6) as z:
    for r, _, fs in os.walk(root):
        for f in sorted(fs):
            p = os.path.join(r, f)
            z.write(p, os.path.relpath(p, root).replace(os.sep, '/'))
PY
done

log '[CI-MACOS 5/6] Build macOS 10.13 legacy bundle (amd64)'
(
  cd "${ROOT}"
  GO_LEGACY="${GO122}" PYTHON_BIN=python3 CLEAN_WORKDIR=1 MAKE_ZIP=1 VERIFY=1 \
    bash desktop/scripts/build-macos-legacy.sh
)
[ -f "${ROOT}/dist/govpn-desktop-legacy-macos-amd64.zip" ] || fail 'legacy zip not produced'
mv -f "${ROOT}/dist/govpn-desktop-legacy-macos-amd64.zip" \
     "${OUT}/govpn-desktop-legacy-macos-amd64.zip"

log '[CI-MACOS 6/6] Verify Mach-O binaries inside every zip and print SHA256'
python3 - "${OUT}" <<'PY'
import hashlib, os, struct, sys, zipfile

out = sys.argv[1]

def macho_info(data):
    if data[:4] != b"\xcf\xfa\xed\xfe":
        return None
    cputype = struct.unpack_from("<i", data, 4)[0]
    ncmds = struct.unpack_from("<I", data, 16)[0]
    off = 32
    minos = None
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", data, off)
        if cmd == 0x32:  # LC_BUILD_VERSION
            _, minos_v, _ = struct.unpack_from("<III", data, off + 8)
            minos = "%d.%d.%d" % ((minos_v >> 16) & 0xFFFF, (minos_v >> 8) & 0xFF, minos_v & 0xFF)
            break
        off += cmdsize
    return cputype, minos, data.count(b"SecTrustCopyCertificateChain")

checks = [
    ("govpn-desktop-macos-arm64.zip", "govpn-desktop-arm64.app/Contents/MacOS/", 0x0100000C, None),
    ("govpn-desktop-macos-amd64.zip", "govpn-desktop-amd64.app/Contents/MacOS/", 0x01000007, None),
    ("govpn-desktop-legacy-macos-amd64.zip", "govpn-desktop-legacy.app/Contents/MacOS/", 0x01000007, "10.13.0"),
]
# Each archive contains both govpn-desktop and govpn in the listed MacOS dir.
for name, prefix, want_cpu, want_minos in checks:
    with zipfile.ZipFile(os.path.join(out, name)) as z:
        for binary in ("govpn-desktop", "govpn"):
            entry = prefix + binary
            info = macho_info(z.read(entry))
            if info is None:
                print("[ERROR] %s: %s is not a 64-bit Mach-O" % (name, entry), file=sys.stderr)
                sys.exit(1)
            cputype, minos, symcount = info
            print("      %s :: %s -> cputype=0x%x minos=%s SecTrustCopyCertificateChain=%d" % (
                name, binary, cputype, minos, symcount))
            if cputype != want_cpu:
                print("[ERROR] unexpected cputype in %s" % entry, file=sys.stderr)
                sys.exit(1)
            if want_minos is not None and (minos != want_minos or symcount != 0):
                print("[ERROR] legacy compatibility broken in %s: minos=%s symcount=%d" % (
                    entry, minos, symcount), file=sys.stderr)
                sys.exit(1)

for name, _, _, _ in checks:
    path = os.path.join(out, name)
    with open(path, 'rb') as f:
        print("      SHA256 %s = %s" % (name, hashlib.sha256(f.read()).hexdigest()))
PY
log "[CI-MACOS DONE] ${OUT}"
