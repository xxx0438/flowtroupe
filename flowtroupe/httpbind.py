# Copyright (C) 2027 Yizhi Liu.
# SPDX-License-Identifier: AGPL-3.0-only

"""Bind stdlib HTTP servers without a reverse-DNS lookup.

``http.server.HTTPServer.server_bind`` calls ``socket.getfqdn(host)``. On some
macOS resolvers that lookup of ``127.0.0.1`` stalls for about 30 seconds, which
keeps the console from becoming healthy during first-run.
"""

from __future__ import annotations

import socket
from typing import Any


def bind_http_server(server: Any) -> None:
    """Bind ``server`` and record address fields without calling getfqdn."""
    if server.allow_reuse_address and hasattr(socket, "SO_REUSEADDR"):
        server.socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if getattr(server, "allow_reuse_port", False) and hasattr(socket, "SO_REUSEPORT"):
        server.socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
    server.socket.bind(server.server_address)
    server.server_address = server.socket.getsockname()
    host, port = server.server_address[:2]
    server.server_name = str(host or "localhost")
    server.server_port = port
