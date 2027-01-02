# MCP Registry listing

FlowTroupe's agent MCP server is described by [`server.json`](../server.json). The registry name is `io.github.xxx0438/flowtroupe`.

The published PyPI package must carry the same name. The package README, which becomes the PyPI description, contains this line:

```html
<!-- mcp-name: io.github.xxx0438/flowtroupe -->
```

`server.json` version and the package version must match the PyPI release. The registry hosts metadata only. The package itself is published to PyPI first.

Publishing to the registry needs `mcp-publisher` and a GitHub login:

```bash
mcp-publisher login github
mcp-publisher publish
```

`mcp-publisher login github` prints a device code and waits for authorization at `https://github.com/login/device`. That step is interactive. Do not publish a registry version until the matching PyPI version is public.

This note is not a claim that a given version is already listed.
