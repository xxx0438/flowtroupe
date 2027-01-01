#!/bin/sh
# Copyright (C) 2027 Yizhi Liu.
# SPDX-License-Identifier: AGPL-3.0-only
#
# FlowTroupe POSIX installer. Detects uv, pipx, or python3, installs the
# package, then runs `flowtroupe quickstart`. Extra arguments are passed
# through to quickstart.
#
# This script does not use sudo. When neither uv nor pipx is present it
# installs into a user virtualenv with the local Python. It does not download
# or execute any other remote installer.
set -eu

PACKAGE="${FLOWTROUPE_PACKAGE:-flowtroupe}"
VENV_DIR="${FLOWTROUPE_INSTALL_VENV:-${HOME}/.local/share/flowtroupe/venv}"

have() {
  command -v "$1" >/dev/null 2>&1
}

prepend_path() {
  for dir in "${HOME}/.local/bin" "${HOME}/.cargo/bin" "${VENV_DIR}/bin"; do
    case ":${PATH}:" in
      *":${dir}:"*) ;;
      *) PATH="${dir}:${PATH}" ;;
    esac
  done
  export PATH
}

install_with_venv() {
  py="$1"
  echo "No uv or pipx found. Installing ${PACKAGE} into ${VENV_DIR}"
  if ! "$py" -m venv "${VENV_DIR}"; then
    echo "Could not create a virtualenv with ${py}. Install python3-venv, uv, or pipx and re-run." >&2
    exit 1
  fi
  "${VENV_DIR}/bin/python" -m pip install --upgrade pip
  "${VENV_DIR}/bin/python" -m pip install -- "${PACKAGE}"
  mkdir -p "${HOME}/.local/bin"
  ln -sfn "${VENV_DIR}/bin/flowtroupe" "${HOME}/.local/bin/flowtroupe"
}

echo "FlowTroupe installer"
prepend_path

if have uv; then
  echo "Installing ${PACKAGE} with uv tool"
  uv tool install --force -- "${PACKAGE}"
elif have pipx; then
  echo "Installing ${PACKAGE} with pipx"
  pipx install --force -- "${PACKAGE}"
elif have python3; then
  install_with_venv python3
else
  echo "Need uv, pipx, or python3 to install FlowTroupe." >&2
  exit 1
fi

prepend_path
if ! have flowtroupe; then
  echo "flowtroupe is not on PATH after install. Add \$HOME/.local/bin to PATH and re-run: flowtroupe quickstart" >&2
  exit 1
fi

echo "Starting flowtroupe quickstart"
exec flowtroupe quickstart "$@"
