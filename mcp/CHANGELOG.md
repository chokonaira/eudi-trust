# Changelog

All notable changes are listed here. The project follows [Semantic Versioning](https://semver.org/);
during 0.x, minor versions may change the tools.

## 0.1.0 (2026-12-20)

First release.

- Tools: `verify_certificate`, `find_trust_services` and `get_trusted_list_status`, read-only, with
  structured output.
- MCP 2026-07-28 over stdio (`npx -y eudi-trust-mcp`) and over Streamable HTTP (hosted at
  `https://eudi-trust.vercel.app/mcp`). Clients on the 2025 versions are served too.
- Trust root from the Official Journal of the EU, through eudi-trust 0.2.1. A country whose list
  fails to reload keeps its previous list while it is current, failed reloads back off, and answers
  carry warnings when lists are out of date or missing.
- Dates are read strictly: a date is 12:00 UTC, and a date-time needs a time zone.
- Text from certificates is cleaned (including invisible Unicode tag characters) and kept apart from
  the verdict, so a forged certificate has no say in the result.
- A verdict card for hosts that support MCP Apps.
