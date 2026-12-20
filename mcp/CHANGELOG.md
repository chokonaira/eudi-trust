# Changelog

All notable changes are listed here. The project follows [Semantic Versioning](https://semver.org/);
during 0.x, minor versions may change the tools.

## 0.1.0 (2026-12-20)

First release.

- Tools: `verify_certificate`, `find_trust_services` and `get_trusted_list_status`, read-only, with
  structured output.
- MCP 2026-07-28 over stdio (`npx -y eudi-trust-mcp`) and over Streamable HTTP (hosted at
  `https://eudi-trust.vercel.app/mcp`). Clients on the 2025 versions are served too.
- Trust root from the Official Journal of the EU, through eudi-trust 0.2.0.
- Text from certificates is cleaned and kept apart from the verdict, so a forged certificate has no
  say in the result.
- A verdict card for hosts that support MCP Apps.
