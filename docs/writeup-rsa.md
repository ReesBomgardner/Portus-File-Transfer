# RSA: why textbook RSA fails, why OAEP exists, and why TLS 1.3 dropped RSA key exchange

This project uses no RSA. Its TLS 1.3 connections agree on keys with X25519 and authenticate
with Ed25519. This note explains why that is the right choice, by showing what goes wrong
with the alternatives. Every attack below is run to the end by `test/portus/RsaAttacksTest.java`
(in `make test`), against keys it makes itself, and recovers the plaintext. The numbers quoted
come from those runs.

## 1. RSA in one paragraph

Pick two large primes p and q, and let n = pq. Choose a public exponent e, and compute the
private exponent d so that ed = 1 modulo (p−1)(q−1). Anyone can encrypt a number m < n as
c = m^e mod n. Only the holder of d can decrypt, because c^d mod n gives m back. Recovering d
from (n, e) is believed to be as hard as factoring n.

"Textbook RSA" is exactly that formula, used on the message directly. Each attack below
breaks it without factoring anything.

## 2. Why textbook RSA fails

**It is deterministic.** The same message always encrypts to the same ciphertext. If the
possible messages are few ("yes", "no"), an eavesdropper encrypts each guess with the public
key and compares. That is a dictionary attack needing no secret at all.
*Test: `textbookRsaIsDeterministicSoAGuessCanBeChecked`.*

**It is malleable.** (m₁^e)(m₂^e) = (m₁m₂)^e mod n. Anyone can turn a ciphertext of m into a
valid ciphertext of 100·m without learning m. In the test, an encrypted payment of 25 becomes
one of 2500. There is no integrity of any kind.
*Test: `textbookRsaIsMalleable`.*

**Malleability makes any decryption service dangerous.** Suppose a service decrypts anything
except one ciphertext it guards. The attacker multiplies that ciphertext by s^e for a random
s. The service sees a new ciphertext, decrypts it to m·s, and the attacker divides by s.
*Test: `aDecryptionServiceThatRefusesOneCiphertextStillRevealsIt` (Cryptopals 41).*

**Small exponents leak short messages.** With e = 3 and m³ < n, nothing is reduced modulo n.
The ciphertext is just m³ as an ordinary integer, and an integer cube root returns m.
*Test: `aSmallExponentAndAShortMessageGiveTheMessageByCubeRoot`.*

Even when m³ > n, sending the same m with e = 3 to three people is fatal (Håstad, 1988). The
Chinese remainder theorem combines the three ciphertexts into m³ modulo n₁n₂n₃, which is m³
itself, and a cube root again gives m.
*Test: `theSameMessageToThreeRecipientsIsRecoveredWithoutAnyKey` (Cryptopals 40).*

**One bit of leakage decrypts everything.** Suppose a service reveals only whether a
decryption is even. Multiplying the ciphertext by 2^e doubles the plaintext. Whether 2m
wrapped past n shows in the parity of the result, and that halves the range m can lie in.
After one query per bit of n (1024 here), only one value is left.
*Test: `oneBitOfEachDecryptionIsEnoughToDecrypt` (Cryptopals 46).*

Each of these comes from the same two properties: textbook RSA is a deterministic permutation,
and it is multiplicatively homomorphic. Padding exists to destroy both.

## 3. PKCS#1 v1.5 padding, and Bleichenbacher's attack

PKCS#1 v1.5 (1993) pads a message before encrypting:
`00 02 | at least eight random non-zero bytes | 00 | message`.

The random bytes make encryption non-deterministic, and the fixed shape means a random
ciphertext usually decrypts to something malformed. That was meant to stop the attacks above.
It doesn't, as soon as the receiver says whether the padding was well formed.

**Bleichenbacher (CRYPTO '98).**
1. A decryption that starts `00 02` lies in a known range [2B, 3B), where B = 2^(8(k−2)) for a
   k-byte modulus.
2. The attacker multiplies the target ciphertext by s^e for chosen values of s. Each answer
   ("well formed" or not) tells them whether m·s mod n lands in that range.
3. Each "yes" narrows the set of values m can have. A few thousand to a few million questions
   later, depending on how strict the check is, one value remains.

In the test, a server that answers only "padding valid or not" for a 512-bit key gave up the
plaintext after about 1,300 questions. A real server leaks this through different error
messages, TLS alerts, or response timing.
*Test: `aServerThatTellsWhetherPaddingIsValidDecryptsForTheAttacker` (Cryptopals 47 and 48).*

**The patch, and why it did not hold.** TLS 1.2 (RFC 5246, section 7.4.7.1) told servers
using RSA key exchange never to reveal bad padding. Instead they continue with a random
premaster secret, so the handshake fails later in the same way whatever went wrong. That
requires every implementation to have no observable difference, including in timing, on a
code path that handles attacker-chosen input.

In 2017 the ROBOT study (Böck, Somorovsky and Young; USENIX Security 2018) found working
Bleichenbacher oracles in the TLS stacks of several major vendors, nineteen years after the
attack was published. A countermeasure that depends on perfect implementation does not hold
in practice.

## 4. Why OAEP exists

OAEP (Optimal Asymmetric Encryption Padding; Bellare and Rogaway, EUROCRYPT '94) replaces
the fixed-shape padding with a randomized, all-or-nothing transform, applied before the RSA
operation:
- A random seed and the padded message are mixed through two rounds of a Feistel-like
  network built from a hash-based mask generation function (MGF1).
- Every bit of the result depends on every bit of the seed and the message.
- On decryption the transform is undone, and a hash of an optional label is checked.

What this buys:
- **Randomized:** the same message never encrypts twice to the same ciphertext, so guesses
  can't be checked (section 2, first attack).
- **Non-malleable in any useful way:** multiplying a ciphertext changes the decrypted block
  unpredictably, and the integrity check rejects it (section 2, second attack).
- **Proven:** RSA-OAEP is secure against adaptive chosen-ciphertext attacks in the random
  oracle model. The original 1994 argument had a gap (Shoup, 2001), and the proof for RSA was
  completed by Fujisaki, Okamoto, Pointcheval and Stern (CRYPTO 2001).

*Test: `oaepIsRandomizedAndRejectsAChangedCiphertext`.* The same message encrypts differently
each time with Java's OAEP. A ciphertext multiplied by 2^e is rejected with a
`BadPaddingException` that says nothing more. Java's `RSA/ECB/NoPadding` is textbook RSA:
deterministic.

**The catch (Manger, CRYPTO 2001).** OAEP's proof assumes that every decryption failure looks
the same. If an implementation reveals which check failed, the first-byte check against the
later ones, that difference is again an oracle. Manger used it to decrypt with only about a
thousand queries for a 1024-bit key. RFC 8017 (PKCS#1 v2.2, section 7.1.2) therefore requires
that the failure causes be indistinguishable. OAEP is the right padding, but RSA encryption
still leaves the implementation exactly one way to fail safely.

RFC 8017 recommends OAEP for new applications, and keeps PKCS#1 v1.5 encryption only for
compatibility with existing ones.

## 5. Why TLS 1.3 dropped RSA key exchange

In TLS 1.2 with RSA key exchange, the client picks the session's premaster secret, encrypts
it to the server's RSA key with PKCS#1 v1.5, and sends it. TLS 1.3 (RFC 8446, 2018) removed
that option entirely, along with static Diffie-Hellman. Every TLS 1.3 handshake agrees on keys
with ephemeral (EC)DHE: both sides make fresh key pairs for each connection and discard them
afterwards. Three reasons:

1. **Forward secrecy.** With RSA key exchange, anyone who records traffic today and obtains
   the server's private key later can decrypt every recorded session. The key might be
   obtained by theft, a court order, or a memory-disclosure bug such as Heartbleed (2014).
   With ephemeral key exchange, the long-term key only signs the handshake. Learning it later
   reveals nothing about past sessions, because their keys no longer exist anywhere.
2. **The padding-oracle tail.** As section 3 shows, RSA key exchange put PKCS#1 v1.5
   decryption of attacker-chosen ciphertexts on every server. Twenty years of Bleichenbacher
   variants (and ROBOT) show that it can't be relied on to be implemented without an oracle.
   TLS 1.3 removes the decryption step, rather than asking implementers to get it perfect.
3. **Fewer options, fewer bugs.** Each removed key-exchange mode is a code path that can't be
   downgraded to or misimplemented. Where RSA keys are still used in TLS 1.3, they only sign,
   and handshake signatures must use RSA-PSS rather than PKCS#1 v1.5.

## 6. What this project does

- **TLS 1.3 only.** Older versions are refused (`TlsTest.refusesOlderTlsVersions`), and
  `openssl s_client` sees TLS 1.3 only (`TlsTest.opensslSeesTls13OnlyAndNoResumption`).
- **Key exchange is X25519**, an ephemeral elliptic-curve Diffie-Hellman exchange. Asked by
  `openssl s_client`, a running server reports `Server Temp Key: X25519` and
  `Cipher is TLS_AES_256_GCM_SHA384`. Every connection is a full handshake
  (`TlsTest.everyConnectionIsAFullHandshake`), so there are no resumption secrets to steal
  either.
- **Identities are Ed25519 keys** (ADR-0002). They are deterministic signatures with no
  padding to get wrong. `openssl s_client` reports `Peer signature type: Ed25519`.
- **No RSA encryption anywhere**, so none of sections 2 to 4 applies. The tests above exist to
  show why.

## How to check this note

- **The attacks are tests:** `make test` runs `RsaAttacksTest`. Each attack must recover the
  exact plaintext, so a broken attack fails rather than passes quietly. That was checked by
  breaking the parity attack on purpose: the test failed.
- **The same ground is covered by public exercises with known answers:** Cryptopals
  (cryptopals.com) set 5 challenge 40 and set 6 challenges 41 and 46 to 48.
- **For an independent read:** someone with a cryptography background checking sections 3
  to 5 against the sources below.

## Sources

- K. Moriarty, B. Kaliski, J. Jonsson, A. Rusch. *PKCS #1: RSA Cryptography Specifications
  Version 2.2*. RFC 8017, 2016. https://www.rfc-editor.org/rfc/rfc8017
- E. Rescorla. *The Transport Layer Security (TLS) Protocol Version 1.3*. RFC 8446, 2018;
  section 1.2 lists what changed from TLS 1.2. https://www.rfc-editor.org/rfc/rfc8446
- T. Dierks, E. Rescorla. *The TLS Protocol Version 1.2*. RFC 5246, 2008; section 7.4.7.1.
  https://www.rfc-editor.org/rfc/rfc5246
- D. Bleichenbacher. *Chosen Ciphertext Attacks Against Protocols Based on the RSA Encryption
  Standard PKCS #1*. CRYPTO '98.
- M. Bellare, P. Rogaway. *Optimal Asymmetric Encryption*. EUROCRYPT '94.
- V. Shoup. *OAEP Reconsidered*. CRYPTO 2001.
- E. Fujisaki, T. Okamoto, D. Pointcheval, J. Stern. *RSA-OAEP Is Secure under the RSA
  Assumption*. CRYPTO 2001.
- J. Manger. *A Chosen Ciphertext Attack on RSA Optimal Asymmetric Encryption Padding (OAEP)
  as Standardized in PKCS #1 v2.0*. CRYPTO 2001.
- J. Håstad. *Solving Simultaneous Modular Equations of Low Degree*. SIAM Journal on
  Computing, 1988.
- D. Boneh. *Twenty Years of Attacks on the RSA Cryptosystem*. Notices of the AMS, 1999.
- H. Böck, J. Somorovsky, C. Young. *Return Of Bleichenbacher's Oracle Threat (ROBOT)*.
  USENIX Security 2018. https://robotattack.org/
- Cryptopals, sets 5 and 6. https://cryptopals.com/
