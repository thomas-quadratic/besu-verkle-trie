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
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.charset.StandardCharsets;
import java.util.Random;

import org.bouncycastle.crypto.digests.KeccakDigest;
import org.bouncycastle.util.encoders.Hex;
import org.junit.jupiter.api.Test;

class Keccak256SinglePermutationTest {

  private static byte[] reference(final byte[] in, final int off, final int len) {
    final KeccakDigest digest = new KeccakDigest(256);
    digest.update(in, off, len);
    final byte[] out = new byte[32];
    digest.doFinal(out, 0);
    return out;
  }

  private static byte[] hash(final byte[] in) {
    final byte[] out = new byte[32];
    Keccak256SinglePermutation.hash(in, 0, in.length, out, 0);
    return out;
  }

  @Test
  void matchesKnownVectors() {
    assertThat(Hex.toHexString(hash(new byte[0])))
        .isEqualTo("c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470");
    assertThat(Hex.toHexString(hash("abc".getBytes(StandardCharsets.US_ASCII))))
        .isEqualTo("4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45");
  }

  @Test
  void matchesBouncyCastleOnEveryLength() {
    final Random random = new Random(7);
    for (int len = 0; len <= Keccak256SinglePermutation.MAX_INPUT; len++) {
      for (int rep = 0; rep < 20; rep++) {
        final byte[] in = new byte[len + 9];
        random.nextBytes(in);
        final int off = random.nextInt(10);
        final byte[] out = new byte[40];
        final int outOff = random.nextInt(9);
        Keccak256SinglePermutation.hash(in, off, len, out, outOff);
        final byte[] digest = new byte[32];
        System.arraycopy(out, outOff, digest, 0, 32);
        assertThat(digest).as("length %d", len).isEqualTo(reference(in, off, len));
      }
    }
  }

  @Test
  void slicesMatchTheConcatenatedMessage() {
    final Random random = new Random(11);
    final byte[] message = new byte[Keccak256SinglePermutation.MAX_INPUT];
    for (int rep = 0; rep < 2000; rep++) {
      random.nextBytes(message);
      final int len = 1 + random.nextInt(Keccak256SinglePermutation.MAX_INPUT);
      final int aLen = random.nextInt(len);
      final int bLen = random.nextInt(len - aLen);
      final int cLen = len - 1 - aLen - bLen;
      final byte[] expected = reference(message, 0, len);
      assertThat(
              Keccak256SinglePermutation.hash(
                  message[0], message, 1, aLen, message, 1 + aLen, bLen + cLen))
          .isEqualTo(expected);
      assertThat(
              Keccak256SinglePermutation.hash(
                  message[0],
                  message,
                  1,
                  aLen,
                  message,
                  1 + aLen,
                  bLen,
                  message,
                  1 + aLen + bLen,
                  cLen))
          .isEqualTo(expected);
    }
  }

  @Test
  void rejectsMoreThanOneBlock() {
    final byte[] in = new byte[136];
    assertThatThrownBy(() -> Keccak256SinglePermutation.hash(in, 0, 136, new byte[32], 0))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> Keccak256SinglePermutation.hash((byte) 1, in, 0, 100, in, 0, 35))
        .isInstanceOf(IllegalArgumentException.class);
  }
}
