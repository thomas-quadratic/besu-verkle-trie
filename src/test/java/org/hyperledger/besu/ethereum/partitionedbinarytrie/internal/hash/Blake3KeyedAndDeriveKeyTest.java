/*
 * Copyright contributors to Besu.
 *
 * Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with
 * the License. You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on
 * an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the License for the
 * specific language governing permissions and limitations under the License.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
package org.hyperledger.besu.ethereum.partitionedbinarytrie.internal.hash;

import static org.assertj.core.api.Assertions.assertThat;

import org.hyperledger.besu.ethereum.partitionedbinarytrie.trie.node.NodeHasher;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Random;

import org.bouncycastle.crypto.digests.Blake3Digest;
import org.bouncycastle.crypto.params.Blake3Parameters;
import org.junit.jupiter.api.Test;

/**
 * Keyed hashing, key derivation and the one-block keyed hash of {@link Blake3Hasher} and {@link
 * Blake3SingleChunk} against BouncyCastle {@link Blake3Digest}, for every input length of one chunk
 * and therefore every block boundary.
 */
class Blake3KeyedAndDeriveKeyTest {

  private static final int MAX = Blake3SingleChunk.MAX_INPUT;

  /** Key of the official BLAKE3 test vectors. */
  private static final byte[] VECTOR_KEY =
      "whats the Elvish word for friend".getBytes(StandardCharsets.US_ASCII);

  /** Context of the official BLAKE3 test vectors. */
  private static final String VECTOR_CONTEXT = "BLAKE3 2019-12-27 16:29:52 test vectors context";

  @Test
  void matchesTheOfficialVectorsForTheEmptyInput() {
    assertThat(Blake3Hasher.keyedHash(VECTOR_KEY, 0, new byte[0], 0, 0))
        .isEqualTo(
            HexFormat.of()
                .parseHex("92b2b75604ed3c761f9d6f62392c8a9227ad0ea3f09573e783f1498a4ed60d26"));
    assertThat(Blake3Hasher.deriveKey(VECTOR_CONTEXT, new byte[0], 0, 0))
        .isEqualTo(
            HexFormat.of()
                .parseHex("2cc39783c223154fea8dfb7c1b1660f2ac2dcbd1c1de8277b0b0dd39b7e50d7d"));
  }

  @Test
  void keyedHashMatchesBouncyCastleForEveryLength() {
    final Random random = new Random(1);
    for (int length = 0; length <= MAX + 65; length++) {
      final byte[] key = randomBytes(random, 32);
      final byte[] input = randomBytes(random, length);
      final byte[] expected = referenceKeyed(key, input);
      assertThat(Blake3Hasher.keyedHash(key, 0, input, 0, length))
          .as("length %d", length)
          .isEqualTo(expected);
      // From a key and an input at an offset, in a larger buffer.
      final byte[] keyBuffer = new byte[45];
      System.arraycopy(key, 0, keyBuffer, 13, 32);
      final byte[] inputBuffer = new byte[length + 9];
      System.arraycopy(input, 0, inputBuffer, 7, length);
      assertThat(Blake3Hasher.keyedHash(keyBuffer, 13, inputBuffer, 7, length))
          .as("length %d at an offset", length)
          .isEqualTo(expected);
    }
  }

  @Test
  void keyedDigestMatchesBouncyCastleFedInParts() {
    final Random random = new Random(2);
    final Blake3SingleChunk digest = new Blake3SingleChunk();
    for (int length = 0; length <= MAX; length++) {
      final byte[] key = randomBytes(random, 32);
      final byte[] input = randomBytes(random, length);
      digest.init(key, 0, Blake3SingleChunk.KEYED_HASH);
      int off = 0;
      while (off < length) {
        final int n = 1 + random.nextInt(Math.min(length - off, 100));
        if (n == 1) {
          digest.update(input[off]);
        } else {
          digest.update(input, off, n);
        }
        off += n;
      }
      final byte[] out = new byte[32];
      digest.doFinal(out, 0);
      assertThat(out).as("length %d", length).isEqualTo(referenceKeyed(key, input));
      // doFinal restarts the keyed mode, not hash mode.
      digest.update(input, 0, length);
      digest.doFinal(out, 0);
      assertThat(out).as("length %d, again", length).isEqualTo(referenceKeyed(key, input));
    }
  }

  @Test
  void deriveKeyMatchesBouncyCastleForEveryMaterialLength() {
    final Random random = new Random(3);
    for (int length = 0; length <= MAX + 65; length++) {
      final byte[] material = randomBytes(random, length);
      assertThat(Blake3Hasher.deriveKey(NodeHasher.BRANCH_KEY_CONTEXT, material, 0, length))
          .as("length %d", length)
          .isEqualTo(referenceDeriveKey(NodeHasher.BRANCH_KEY_CONTEXT, material));
    }
  }

  @Test
  void deriveKeyMatchesBouncyCastleForEveryContextLength() {
    final Random random = new Random(4);
    for (int length = 0; length <= MAX + 65; length++) {
      final char[] chars = new char[length];
      for (int i = 0; i < length; i++) {
        chars[i] = (char) ('a' + random.nextInt(26));
      }
      final String context = new String(chars);
      final byte[] material = randomBytes(random, random.nextInt(140));
      assertThat(Blake3Hasher.deriveKey(context, material, 0, material.length))
          .as("context length %d", length)
          .isEqualTo(referenceDeriveKey(context, material));
    }
  }

  @Test
  void oneBlockKeyedHashMatchesBouncyCastleAndTheGeneralPath() {
    final Random random = new Random(5);
    for (int i = 0; i < 2000; i++) {
      final byte[] key = randomBytes(random, 32);
      final byte[] left = randomBytes(random, 32);
      final byte[] right = randomBytes(random, 32);
      final byte[] expected = referenceKeyed(key, concat(left, right));

      // Halves, key and output inside larger buffers at independent offsets.
      final int keyOff = random.nextInt(40);
      final int leftOff = random.nextInt(40);
      final int rightOff = random.nextInt(40);
      final int outOff = random.nextInt(40);
      final byte[] keys = embed(random, key, keyOff);
      final byte[] lefts = embed(random, left, leftOff);
      final byte[] rights = embed(random, right, rightOff);
      final byte[] out = randomBytes(random, outOff + 32 + 5);
      final byte[] before = out.clone();

      Blake3Hasher.keyedHash64(keys, keyOff, lefts, leftOff, rights, rightOff, out, outOff);

      assertThat(Arrays.copyOfRange(out, outOff, outOff + 32)).isEqualTo(expected);
      assertThat(Arrays.copyOfRange(out, 0, outOff))
          .isEqualTo(Arrays.copyOfRange(before, 0, outOff));
      assertThat(Arrays.copyOfRange(out, outOff + 32, out.length))
          .isEqualTo(Arrays.copyOfRange(before, outOff + 32, out.length));
      assertThat(Blake3Hasher.keyedHash(keys, keyOff, lefts, leftOff, rights, rightOff))
          .isEqualTo(expected);
    }
  }

  @Test
  void oneBlockKeyedHashMayOverwriteItsOwnInput() {
    final Random random = new Random(6);
    final byte[] key = randomBytes(random, 32);
    final byte[] buffer = randomBytes(random, 64);
    final byte[] expected = referenceKeyed(key, buffer);
    Blake3Hasher.keyedHash64(key, 0, buffer, 0, buffer, 32, buffer, 16);
    assertThat(Arrays.copyOfRange(buffer, 16, 48)).isEqualTo(expected);
  }

  @Test
  void hashModeIsRestoredAfterKeyedAndDerivedHashes() {
    final Random random = new Random(7);
    for (int length = 0; length <= MAX; length += 37) {
      final byte[] input = randomBytes(random, length);
      Blake3Hasher.keyedHash(randomBytes(random, 32), 0, input, 0, length);
      assertThat(Blake3Hasher.hashRaw(input, 0, length)).isEqualTo(referenceHash(input));
      Blake3Hasher.deriveKey("context", input, 0, length);
      assertThat(Blake3Hasher.hashRaw(input, 0, length)).isEqualTo(referenceHash(input));
    }
  }

  @Test
  void branchKeysAreDerivedFromTheirSplitBit() {
    final byte[] table = NodeHasher.BranchKeys.TABLE;
    assertThat(table).hasSize(32 * NodeHasher.BRANCH_KEY_COUNT);
    for (int d = 0; d < NodeHasher.BRANCH_KEY_COUNT; d++) {
      assertThat(Arrays.copyOfRange(table, 32 * d, 32 * d + 32))
          .as("K[%d]", d)
          .isEqualTo(
              referenceDeriveKey(
                  NodeHasher.BRANCH_KEY_CONTEXT, new byte[] {(byte) (d >>> 8), (byte) d}));
    }
  }

  static byte[] referenceHash(final byte[] input) {
    final Blake3Digest digest = new Blake3Digest(256);
    return finish(digest, input);
  }

  static byte[] referenceKeyed(final byte[] key, final byte[] input) {
    final Blake3Digest digest = new Blake3Digest(256);
    digest.init(Blake3Parameters.key(key));
    return finish(digest, input);
  }

  static byte[] referenceDeriveKey(final String context, final byte[] material) {
    final Blake3Digest digest = new Blake3Digest(256);
    digest.init(Blake3Parameters.context(context.getBytes(StandardCharsets.UTF_8)));
    return finish(digest, material);
  }

  private static byte[] finish(final Blake3Digest digest, final byte[] input) {
    digest.update(input, 0, input.length);
    final byte[] out = new byte[32];
    digest.doFinal(out, 0);
    return out;
  }

  private static byte[] concat(final byte[] a, final byte[] b) {
    final byte[] out = Arrays.copyOf(a, a.length + b.length);
    System.arraycopy(b, 0, out, a.length, b.length);
    return out;
  }

  /** {@code bytes} at {@code off} in a buffer of random bytes, 7 longer than needed. */
  private static byte[] embed(final Random random, final byte[] bytes, final int off) {
    final byte[] buffer = randomBytes(random, off + bytes.length + 7);
    System.arraycopy(bytes, 0, buffer, off, bytes.length);
    return buffer;
  }

  private static byte[] randomBytes(final Random random, final int length) {
    final byte[] bytes = new byte[length];
    random.nextBytes(bytes);
    return bytes;
  }
}
