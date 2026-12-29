#!/usr/bin/env bash
# CI-only Linux CLI build for GitHub Actions (isolated from local manual scripts).
# Output: dist/ci/linux/govpn-linux-amd64.zip only.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
OUT="${ROOT}/dist/ci/linux"

log() { printf '%s\n' "$*"; }
fail() { printf '[CI-LINUX ERROR] %s\n' "$*" >&2; exit 1; }

log '[CI-LINUX 1/4] Environment check'
command -v go >/dev/null 2>&1 || fail 'go not found on PATH'
command -v python3 >/dev/null 2>&1 || fail 'python3 not found on PATH'
[ -f "${ROOT}/README-Linux.txt" ] || fail "missing ${ROOT}/README-Linux.txt"
go version

log '[CI-LINUX 2/4] Build CLI (linux/amd64, CGO_ENABLED=0)'
mkdir -p "${OUT}"
rm -f "${OUT}/govpn" "${OUT}/README-Linux.txt" "${OUT}/govpn-linux-amd64.zip"
(
  cd "${ROOT}"
  CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "-s -w" -o "${OUT}/govpn" .
)
cp "${ROOT}/README-Linux.txt" "${OUT}/README-Linux.txt"

log '[CI-LINUX 3/4] Package govpn-linux-amd64.zip (govpn mode 0755)'
python3 - "${OUT}/govpn-linux-amd64.zip" "${OUT}/govpn" "${OUT}/README-Linux.txt" <<'PY'
import sys, zipfile
zpath, bin_path, readme = sys.argv[1:4]
with zipfile.ZipFile(zpath, 'w', zipfile.ZIP_DEFLATED, compresslevel=6) as z:
    info = zipfile.ZipInfo('govpn')
    info.external_attr = 0o755 << 16
    with open(bin_path, 'rb') as f:
        z.writestr(info, f.read())
    z.write(readme, 'README-Linux.txt')
PY

log '[CI-LINUX 4/4] Verify ELF header and SHA256, then clean intermediates'
python3 - "${OUT}/govpn" "${OUT}/govpn-linux-amd64.zip" <<'PY'
import hashlib, struct, sys, zipfile
bin_path, zpath = sys.argv[1:3]
with open(bin_path, 'rb') as f:
    header = f.read(20)
ok = (header[:4] == bytes([127, 69, 76, 70])
      and header[4] == 2
      and struct.unpack_from('<H', header, 18)[0] == 62)
print('      ELF64 x86-64:', ok)
if not ok:
    sys.exit(1)
with open(zpath, 'rb') as f:
    print('      zip sha256=%s (%d bytes)' % (hashlib.sha256(f.read()).hexdigest(), __import__('os').path.getsize(zpath)))
with zipfile.ZipFile(zpath) as z:
    names = set(z.namelist())
    assert names == {'govpn', 'README-Linux.txt'}, names
    info = z.getinfo('govpn')
    print('      zip govpn mode=0%o size=%d' % ((info.external_attr >> 16) & 0o777, info.file_size))
    if ((info.external_attr >> 16) & 0o777) != 0o755:
        sys.exit(1)
PY
rm -f "${OUT}/govpn" "${OUT}/README-Linux.txt"
[ -f "${OUT}/govpn-linux-amd64.zip" ] || fail 'missing final archive'
log "[CI-LINUX DONE] ${OUT}/govpn-linux-amd64.zip"
