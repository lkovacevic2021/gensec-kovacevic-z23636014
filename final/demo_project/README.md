# CryptoGuard AI demo project

This directory is a static-analysis fixture for screencasts and local testing.
The insecure examples contain synthetic placeholders only; they are not valid
credentials. Neither Python example needs to be run. The audit tools parse source
without executing it, changing it, or sending it elsewhere.

## Expected findings

- `insecure_example.py` includes fake API-key, password, access-token, and private-key
  assignments; MD5; predictable randomness used for a token; disabled TLS verification;
  and RSA/ECC public-key operations. These are intended to trigger credential,
  cryptographic-practice, and future quantum-migration findings.
- `secure_example.py` shows environment-based secret loading, scrypt password hashing,
  `secrets`-based randomness, HMAC-SHA-256, AES-GCM, and verified HTTPS. Its FIPS
  references are informational examples, not evidence that a conforming post-quantum
  implementation is present or secure.
- `requirements.txt` pins three deliberately outdated packages for OSV testing:
  `requests==2.19.1` (CVE-2018-18074; fixed in 2.20.0),
  `urllib3==1.24.1` (CVE-2019-11324; fixed in 1.24.2), and
  `PyYAML==5.3.1` (CVE-2020-14343; fixed in 5.4). These version/advisory pairs were
  checked against the public OSV API. OSV results can change as advisories are updated.

The package versions are intentionally vulnerable for demonstration. **Do not install
them.** Vulnerability reports reflect known advisories, not proof that a package is
reachable or exploitable in a particular application. Likewise, classical public-key
findings describe future quantum migration risk, not an existing break.
