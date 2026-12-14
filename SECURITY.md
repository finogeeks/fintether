# Security

## Reporting a vulnerability

Please report suspected security issues **privately** using [GitHub Security Advisories](https://github.com/finogeeks/fintether/security/advisories/new) for this repository. Do not open a public issue for exploitable defects.

Include enough detail to reproduce the issue (affected component, version or commit, configuration, and impact). We will acknowledge receipt and work with you on coordinated disclosure.

## Plaintext tool payloads

Tool arguments and results pass through the gateway in plaintext. The gateway can read them until encrypted payloads ship. The reserved seal is `SealedToolPayload` (`hpke-x25519-hkdf-sha256-chacha20poly1305` in `fintether-protocol`). Live tool calls do not accept that object.

After `fintetherd enroll-owner-grant-key`, the device refuses a write whose approval signature is missing, wrong, or expired. A password does not replace that signature. The gateway does not hold the owner signing key. Hardware-backed device keys are reported and are not available; the live device key stays the file `device.key`.

## Supported versions

Security fixes are prioritized on the default development branch (`main`) and on supported release tags as documented in release notes when they exist.