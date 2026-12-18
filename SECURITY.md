# Security policy

`eudi-trust` decides whether certificates are trusted, so a bug here can let a forged credential
through. Reports are taken seriously.

## Reporting a vulnerability

Report it privately through GitHub: **Security → Report a vulnerability** on this repository
([direct link](https://github.com/chokonaira/eudi-trust/security/advisories/new)). Please do not open
a public issue.

Include what you found, how to reproduce it (a minimal trusted list or certificate chain helps), and
what an attacker could achieve. You will get an acknowledgement within 7 days. Fixes are released as
quickly as possible, and reporters are credited in the advisory unless they prefer otherwise.

## Supported versions

During the 0.x preview, only the latest release gets security fixes.

## Scope

In scope: anything that makes the library accept a list, signature or certificate chain it should
refuse, crash on hostile input, or use unbounded memory or time. Out of scope: problems in the trusted
lists themselves, which belong to the bodies that publish them.
