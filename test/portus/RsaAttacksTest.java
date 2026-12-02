package portus;

import portus.TestRun.Failure;
import javax.crypto.BadPaddingException;
import javax.crypto.Cipher;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPublicKey;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.List;
import java.util.Random;

import static portus.TestRun.check;
import static portus.TestRun.expect;

/**
 * The demonstrations behind docs/writeup-rsa.md: each attack on RSA used without padding, or
 * with PKCS#1 v1.5 padding, run to the end, recovering the plaintext. Then the same moves
 * against OAEP, failing.
 * Nothing here is used by the project, which has no RSA at all (TLS 1.3 with ECDHE, Ed25519
 * keys).
 *
 * <p>Keys are small (512 to 1024 bits) so the attacks finish in seconds; none depends on the
 * size. Randomness is seeded, so a run is the same every time. The Cryptopals exercises that
 * cover the same ground: set 5 challenge 40, set 6 challenges 41 and 46 to 48.
 */
public final class RsaAttacksTest {
    private static final BigInteger E3 = BigInteger.valueOf(3);
    private static final BigInteger E65537 = BigInteger.valueOf(65537);

    /** An RSA key: textbook arithmetic only, so every step is visible. */
    private record Rsa(BigInteger n, BigInteger e, BigInteger d) {
        static Rsa generate(int bits, BigInteger e, Random random) {
            while (true) {
                BigInteger p = BigInteger.probablePrime(bits / 2, random);
                BigInteger q = BigInteger.probablePrime(bits - bits / 2, random);
                BigInteger phi = p.subtract(BigInteger.ONE).multiply(q.subtract(BigInteger.ONE));
                if (p.equals(q) || !phi.gcd(e).equals(BigInteger.ONE)) continue;
                BigInteger n = p.multiply(q);
                if (n.bitLength() != bits) continue;
                return new Rsa(n, e, e.modInverse(phi));
            }
        }

        BigInteger encrypt(BigInteger m) {
            return m.modPow(e, n);
        }

        BigInteger decrypt(BigInteger c) {
            return c.modPow(d, n);
        }

        int bytes() {
            return (n.bitLength() + 7) / 8;
        }
    }

    private static BigInteger text(String s) {
        return new BigInteger(1, s.getBytes(StandardCharsets.UTF_8));
    }

    private static String text(BigInteger m) {
        byte[] b = m.toByteArray();
        if (b.length > 1 && b[0] == 0) b = Arrays.copyOfRange(b, 1, b.length);
        return new String(b, StandardCharsets.UTF_8);
    }

    // ------------------------------------------------------------------ textbook RSA

    /**
     * Encryption with no randomness: the same message always gives the same ciphertext. Anyone
     * who can guess the few possible messages encrypts each with the public key and compares,
     * without ever touching the private key.
     */
    void textbookRsaIsDeterministicSoAGuessCanBeChecked() {
        Rsa key = Rsa.generate(1024, E65537, new Random(1));
        BigInteger intercepted = key.encrypt(text("vote: no"));
        String found = null;
        for (String guess : List.of("vote: yes", "vote: no", "vote: abstain")) {
            if (key.encrypt(text(guess)).equals(intercepted)) found = guess;
        }
        expect(found, "vote: no");
    }

    /**
     * Malleable: (m^e)(s^e) = (ms)^e, so anyone can turn a ciphertext of m into one of m*s
     * without knowing m. Here a payment of 25 becomes one of 2500.
     */
    void textbookRsaIsMalleable() {
        Rsa key = Rsa.generate(1024, E65537, new Random(2));
        BigInteger c = key.encrypt(BigInteger.valueOf(25));
        BigInteger changed = c.multiply(key.encrypt(BigInteger.valueOf(100))).mod(key.n());
        expect(key.decrypt(changed), BigInteger.valueOf(2500));
    }

    /**
     * Cryptopals 41. A service decrypts anything except the one ciphertext it was asked to keep
     * secret. Blinding it with a random s gets it decrypted anyway: the answer is m*s, and
     * dividing by s gives m.
     */
    void aDecryptionServiceThatRefusesOneCiphertextStillRevealsIt() {
        Rsa key = Rsa.generate(1024, E65537, new Random(3));
        BigInteger secret = key.encrypt(text("the secret"));
        java.util.function.Function<BigInteger, BigInteger> service = c -> {
            if (c.equals(secret)) throw new IllegalArgumentException("refused");
            return key.decrypt(c);
        };
        BigInteger s = new BigInteger(512, new Random(30)).add(BigInteger.TWO);
        BigInteger answer = service.apply(secret.multiply(key.encrypt(s)).mod(key.n()));
        expect(text(answer.multiply(s.modInverse(key.n())).mod(key.n())), "the secret");
    }

    /**
     * With e = 3 and a short message, m^3 is smaller than n, so no reduction happens: the
     * ciphertext is m^3 as an ordinary number, and its cube root is the message.
     */
    void aSmallExponentAndAShortMessageGiveTheMessageByCubeRoot() {
        Rsa key = Rsa.generate(1024, E3, new Random(4));
        BigInteger c = key.encrypt(text("attack at dawn"));
        expect(text(cubeRoot(c)), "attack at dawn");
    }

    /**
     * Håstad's broadcast attack (Cryptopals 40). The same message, sent with e = 3 to three
     * people with different keys, is recovered from the three ciphertexts: the Chinese remainder
     * theorem gives m^3 modulo n1*n2*n3, which is m^3 itself, whose cube root is m. The message
     * is long enough that each ciphertext on its own is reduced, so the previous attack fails.
     */
    void theSameMessageToThreeRecipientsIsRecoveredWithoutAnyKey() {
        Random random = new Random(5);
        List<Rsa> keys = List.of(Rsa.generate(1024, E3, random), Rsa.generate(1024, E3, random), Rsa.generate(1024, E3, random));
        BigInteger m = text("meet at the north gate at nine, bring the documents, tell no one about this message");
        check(m.pow(3).compareTo(keys.get(0).n()) > 0, "m^3 must be larger than one modulus, or one ciphertext would do");
        BigInteger product = BigInteger.ONE;
        for (Rsa k : keys) product = product.multiply(k.n());
        BigInteger cubed = BigInteger.ZERO;
        for (Rsa k : keys) {
            BigInteger others = product.divide(k.n());
            cubed = cubed.add(k.encrypt(m).multiply(others).multiply(others.modInverse(k.n())));
        }
        expect(cubeRoot(cubed.mod(product)), m);
    }

    /**
     * Cryptopals 46. A service that reveals one bit, whether the plaintext is even, decrypts
     * everything. Multiplying the ciphertext by 2^e doubles the plaintext; whether 2m wrapped
     * past n shows in its parity, which halves the range m can be in. Bit-length-of-n queries
     * narrow it to one number.
     */
    void oneBitOfEachDecryptionIsEnoughToDecrypt() {
        Rsa key = Rsa.generate(1024, E65537, new Random(6));
        BigInteger m = text("one bit at a time");
        BigInteger c = key.encrypt(m);
        BigInteger two = key.encrypt(BigInteger.TWO);
        BigInteger lo = BigInteger.ZERO, hi = key.n(); // m lies in [lo, hi), kept as fractions over 2^i
        BigInteger den = BigInteger.ONE;
        int queries = 0;
        for (int i = 0; i < key.n().bitLength(); i++) {
            c = c.multiply(two).mod(key.n());
            boolean even = !key.decrypt(c).testBit(0); // the only thing the service tells
            queries++;
            lo = lo.shiftLeft(1);
            hi = hi.shiftLeft(1);
            den = den.shiftLeft(1);
            BigInteger mid = lo.add(hi).shiftRight(1);
            if (even) hi = mid; else lo = mid;
        }
        BigInteger found = hi.divide(den);
        expect(found, m);
        System.out.println("      parity oracle: " + queries + " queries");
    }

    // ------------------------------------------------------------------ PKCS#1 v1.5 padding

    /** PKCS#1 v1.5 encryption padding: 00 02, at least eight non-zero random bytes, 00, the message. */
    private static BigInteger pkcs1v15(byte[] message, int k, Random random) {
        byte[] block = new byte[k];
        block[1] = 2;
        int padding = k - 3 - message.length;
        check(padding >= 8, "message too long");
        for (int i = 2; i < 2 + padding; i++) {
            int b;
            do { b = random.nextInt(256); } while (b == 0);
            block[i] = (byte) b;
        }
        System.arraycopy(message, 0, block, k - message.length, message.length);
        return new BigInteger(1, block);
    }

    /**
     * Bleichenbacher (1998), Cryptopals 47 and 48. A server that says only whether a
     * ciphertext's padding is well formed (starts 00 02) decrypts any ciphertext for the
     * attacker. A conforming result means the plaintext lies in [2B, 3B), with B = 2^(8(k-2)).
     * Multiplying by s^e and asking again narrows that range until one value is left. This is
     * the attack that ROBOT (2017) found still working against TLS servers nineteen years later.
     */
    void aServerThatTellsWhetherPaddingIsValidDecryptsForTheAttacker() {
        Random random = new Random(7);
        Rsa key = Rsa.generate(512, E65537, random);
        int k = key.bytes();
        BigInteger b = BigInteger.ONE.shiftLeft(8 * (k - 2));
        BigInteger b2 = b.shiftLeft(1), b3 = b.multiply(BigInteger.valueOf(3));
        BigInteger m = pkcs1v15("pay to the order of".getBytes(StandardCharsets.UTF_8), k, random);
        BigInteger c0 = key.encrypt(m);
        long[] queries = {0};
        java.util.function.Predicate<BigInteger> paddingIsValid = c -> {
            queries[0]++;
            if (queries[0] > 5_000_000) throw new IllegalStateException("too many queries");
            BigInteger p = key.decrypt(c);
            return p.compareTo(b2) >= 0 && p.compareTo(b3) < 0; // the block starts 00 02
        };
        java.util.function.Function<BigInteger, BigInteger> times = s -> c0.multiply(s.modPow(key.e(), key.n())).mod(key.n());
        BigInteger n = key.n();

        // c0 is already well formed, so the search starts at step 2 (no blinding needed).
        List<BigInteger[]> ranges = java.util.Collections.singletonList(new BigInteger[]{b2, b3.subtract(BigInteger.ONE)});
        BigInteger s = ceilDiv(n, b3);
        while (!paddingIsValid.test(times.apply(s))) s = s.add(BigInteger.ONE); // step 2.a
        while (true) {
            // Step 3: every range the plaintext can still be in, given that m*s is well formed.
            List<BigInteger[]> next = new ArrayList<>();
            for (BigInteger[] range : ranges) {
                BigInteger a = range[0], hiRange = range[1];
                BigInteger rLow = ceilDiv(a.multiply(s).subtract(b3).add(BigInteger.ONE), n);
                BigInteger rHigh = hiRange.multiply(s).subtract(b2).divide(n);
                for (BigInteger r = rLow; r.compareTo(rHigh) <= 0; r = r.add(BigInteger.ONE)) {
                    BigInteger newA = a.max(ceilDiv(b2.add(r.multiply(n)), s));
                    BigInteger newB = hiRange.min(b3.subtract(BigInteger.ONE).add(r.multiply(n)).divide(s));
                    if (newA.compareTo(newB) <= 0) next.add(new BigInteger[]{newA, newB});
                }
            }
            ranges = merge(next);
            // Step 4: one value left.
            if (ranges.size() == 1 && ranges.get(0)[0].equals(ranges.get(0)[1])) break;
            if (ranges.size() > 1) { // step 2.b: the next s that gives a well-formed result
                do s = s.add(BigInteger.ONE); while (!paddingIsValid.test(times.apply(s)));
            } else { // step 2.c: one range; search s in the windows each r allows
                BigInteger a = ranges.get(0)[0], hiRange = ranges.get(0)[1];
                BigInteger r = ceilDiv(hiRange.multiply(s).subtract(b2).shiftLeft(1), n);
                search:
                while (true) {
                    BigInteger sLow = ceilDiv(b2.add(r.multiply(n)), hiRange);
                    BigInteger sHigh = b3.add(r.multiply(n)).divide(a);
                    for (BigInteger t = sLow; t.compareTo(sHigh) <= 0; t = t.add(BigInteger.ONE)) {
                        if (paddingIsValid.test(times.apply(t))) {
                            s = t;
                            break search;
                        }
                    }
                    r = r.add(BigInteger.ONE);
                }
            }
        }
        BigInteger found = ranges.get(0)[0];
        expect(found, m);
        byte[] block = found.toByteArray();
        int zero = 1;
        while (block[zero] != 0) zero++;
        expect(new String(Arrays.copyOfRange(block, zero + 1, block.length), StandardCharsets.UTF_8), "pay to the order of");
        System.out.println("      Bleichenbacher: " + queries[0] + " padding questions for a " + n.bitLength() + "-bit key");
    }

    // ------------------------------------------------------------------ OAEP, for contrast

    /**
     * OAEP, as Java provides it: the same message encrypts differently every time (so a guess
     * can't be checked), and a ciphertext multiplied as above no longer decrypts (so it can't
     * be changed usefully). Java's "NoPadding" is textbook RSA: deterministic, and malleable.
     */
    void oaepIsRandomizedAndRejectsAChangedCiphertext() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        KeyPair pair = generator.generateKeyPair();
        RSAPublicKey pub = (RSAPublicKey) pair.getPublic();
        byte[] message = "vote: no".getBytes(StandardCharsets.UTF_8);

        Cipher oaep = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        oaep.init(Cipher.ENCRYPT_MODE, pub);
        byte[] first = oaep.doFinal(message);
        oaep.init(Cipher.ENCRYPT_MODE, pub);
        byte[] second = oaep.doFinal(message);
        check(!Arrays.equals(first, second), "OAEP gave the same ciphertext twice");

        BigInteger changed = new BigInteger(1, first).multiply(BigInteger.TWO.modPow(pub.getPublicExponent(), pub.getModulus()))
                .mod(pub.getModulus());
        Cipher decrypt = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        decrypt.init(Cipher.DECRYPT_MODE, pair.getPrivate());
        expect(new String(decrypt.doFinal(first), StandardCharsets.UTF_8), "vote: no");
        try {
            decrypt.doFinal(toBytes(changed, pub.getModulus()));
            throw new Failure("a changed OAEP ciphertext decrypted");
        } catch (BadPaddingException expected) {
            // refused, with nothing about why
        }

        Cipher textbook = Cipher.getInstance("RSA/ECB/NoPadding");
        textbook.init(Cipher.ENCRYPT_MODE, pub);
        byte[] t1 = textbook.doFinal(message);
        textbook.init(Cipher.ENCRYPT_MODE, pub);
        check(Arrays.equals(t1, textbook.doFinal(message)), "NoPadding was expected to be deterministic");
    }

    // ------------------------------------------------------------------ arithmetic

    private static BigInteger ceilDiv(BigInteger a, BigInteger b) {
        BigInteger[] qr = a.divideAndRemainder(b);
        return qr[1].signum() > 0 ? qr[0].add(BigInteger.ONE) : qr[0];
    }

    /** The integer cube root, by Newton's method from above. */
    static BigInteger cubeRoot(BigInteger x) {
        if (x.signum() == 0) return x;
        BigInteger r = BigInteger.ONE.shiftLeft(x.bitLength() / 3 + 1);
        while (true) {
            BigInteger next = r.shiftLeft(1).add(x.divide(r.multiply(r))).divide(E3);
            if (next.compareTo(r) >= 0) return r;
            r = next;
        }
    }

    private static List<BigInteger[]> merge(List<BigInteger[]> ranges) {
        List<BigInteger[]> sorted = new ArrayList<>(ranges);
        sorted.sort(Comparator.comparing(r -> r[0]));
        List<BigInteger[]> merged = new ArrayList<>();
        for (BigInteger[] r : sorted) {
            if (!merged.isEmpty() && r[0].compareTo(merged.get(merged.size() - 1)[1].add(BigInteger.ONE)) <= 0) {
                BigInteger[] last = merged.get(merged.size() - 1);
                last[1] = last[1].max(r[1]);
            } else {
                merged.add(new BigInteger[]{r[0], r[1]});
            }
        }
        return merged;
    }

    private static byte[] toBytes(BigInteger x, BigInteger modulus) {
        int k = (modulus.bitLength() + 7) / 8;
        byte[] raw = x.toByteArray();
        byte[] out = new byte[k];
        int copy = Math.min(raw.length, k);
        System.arraycopy(raw, raw.length - copy, out, k - copy, copy);
        return out;
    }

    // ------------------------------------------------------------------ running

    public static void main(String[] args) throws Exception {
        TestRun.run(RsaAttacksTest.class, args);
    }
}
