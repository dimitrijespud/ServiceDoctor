#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BIN_DIR="${HOME}/.local/bin"
MAN_DIR="${HOME}/.local/share/man/man1"
PRIMARY="${BIN_DIR}/sdr"
ALIAS="${BIN_DIR}/servicedoctor"

chmod +x "${SCRIPT_DIR}/servicedoctor.py"
mkdir -p "${BIN_DIR}" "${MAN_DIR}"
ln -sf "${SCRIPT_DIR}/servicedoctor.py" "${PRIMARY}"
ln -sf "${SCRIPT_DIR}/servicedoctor.py" "${ALIAS}"
ln -sf "${SCRIPT_DIR}/man/sdr.1" "${MAN_DIR}/sdr.1"
ln -sf "${SCRIPT_DIR}/man/sdr.1" "${MAN_DIR}/servicedoctor.1"

echo "Installed sdr -> ${PRIMARY}"
echo "Installed alias servicedoctor -> ${ALIAS}"
echo "Installed man pages -> ${MAN_DIR}/sdr.1, ${MAN_DIR}/servicedoctor.1"
if [[ ":${PATH}:" != *":${BIN_DIR}:"* ]]; then
  echo "Note: ${BIN_DIR} is not currently in your PATH. Add this to your shell profile:"
  echo "  export PATH=\"\$HOME/.local/bin:\$PATH\""
fi
echo "Run 'sdr' for a systemd overview, 'sdr --help' for options, or 'man sdr' for the manual page."
