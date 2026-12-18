# Contributing

Thank you for helping. This library sits on the trust path of identity checks, so changes are held to
a high bar.

## Before you start

- For a bug, open an issue with a minimal list or chain that reproduces it.
- For a feature, open a discussion first, so the design can be agreed before you write code.
- Security problems go through [SECURITY.md](SECURITY.md), not public issues.

## Working on the code

```sh
npm ci
npm run check   # type check, tests, build and package checks
```

- Every behaviour change comes with tests, including the attack that the change defends against.
- Every rule taken from a standard names it in a comment: the document and clause.
- No new runtime dependency without a discussion.
- Keep the public API typed and documented in the README.

## Pull requests

Keep each pull request to one change, describe what it does and why, and make sure `npm run check`
passes. By contributing you agree that your contribution is licensed under the Apache License 2.0.
