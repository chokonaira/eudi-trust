# Changelog

All notable changes are listed here. The project follows [Semantic Versioning](https://semver.org/);
during 0.x, minor versions may change the API.

## 0.1.0 (unreleased)

First preview.

- Load the EU List of Trusted Lists and the national trusted lists it points to (ETSI TS 119 612),
  verifying each XML signature along the chain.
- Check certificate chains against listed trust services, with service history, status, type and
  territory filters.
- Hardened XML signature checks: one enveloped signature over the whole document, keys only from
  expected certificates, no SHA-1 by default, ECDSA support.
- Safe XML parsing and downloads: no DOCTYPE, size limits, timeouts.
