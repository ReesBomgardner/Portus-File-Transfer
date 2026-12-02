# ADR-0008: Which protocol versions a release speaks

- Status: Accepted
- Related: [protocol.md](../protocol.md) section 6.1

Only version 1 exists. When there is a second:

1. A release speaks the current version and the one before it, so a device one update behind
   still connects. A version with a security flaw is dropped at once, and devices that speak
   only it get `UNSUPPORTED_VERSION`.
2. `HELLO` up to `max_version` never changes (section 6.1, rule 3), so any two releases can
   tell each other what they speak.
3. Each version's examples go into section 11, which every implementation's tests read.

Verification: `ProtocolTest.refusesAVersionItDoesNotSpeak`; `ProtocolTest.specExamplesMatchByteForByte`
and the reference server's tests read section 11.
