#!/bin/sh
# Copyright (C) 2027 Yizhi Liu.
# SPDX-License-Identifier: AGPL-3.0-only
#
# FlowTroupe POSIX installer. Detects uv, pipx, or python3, installs the
# package, then runs `flowtroupe quickstart`. Extra arguments are passed
# through to quickstart.
set -eu

PACKAGE="${FLOWTROUPE_PACKAGE:-flowtroupe}"
UV_INSTALL_URL="https://astral.sh/uv/install.sh"

have() {
  command -v "$1" >/dev/null 2>&1
}

prepend_path() {
  for dir in "${HOME}/.local/bin" "${HOME}/.cargo/bin"; do
    case ":${PATH}:" in
      *":${dir}:"*) ;;
      *) PATH="${dir}:${PATH}" ;;
    esac
  done
  export PATH
}

install_uv() {
  echo "No uv or pipx found. Installing uv with the official installer:"
  echo "  ${UV_INSTALL_URL}"
  if have curl; then
    curl -LsSf --connect-timeout 15 --max-time 120 "${UV_INSTALL_URL}" | sh
  elif have wget; then
    wget -qO- --timeout=30 --tries=2 "${UV_INSTALL_URL}" | sh
  else
    echo "Need curl or wget to install uv from the official installer." >&2
    exit 1
  fi
  prepend_path
  if ! have uv; then
    echo "uv was installed but is not on PATH. Add \$HOME/.local/bin to PATH and re-run." >&2
    exit 1
  fi
}

echo "FlowTroupe installer"
prepend_path

if have uv; then
  echo "Installing ${PACKAGE} with uv tool"
  uv tool install --force "${PACKAGE}"
elif have pipx; then
  echo "Installing ${PACKAGE} with pipx"
  pipx install --force "${PACKAGE}"
elif have python3; then
  install_uv
  echo "Installing ${PACKAGE} with uv tool"
  uv tool install --force "${PACKAGE}"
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
