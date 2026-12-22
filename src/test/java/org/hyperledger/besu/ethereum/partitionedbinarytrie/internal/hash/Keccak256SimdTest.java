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

import java.util.Arrays;
import java.util.Random;

import jdk.incubator.vector.LongVector;
import org.bouncycastle.crypto.digests.KeccakDigest;
import org.junit.jupiter.api.Test;

/**
 * {@link Keccak256Simd} against BouncyCastle, for full and partial batches and every length. The
 * vector width follows {@code -Dkeccak.simd.bits}; e.g. {@code
 * JAVA_TOOL_OPTIONS=-Dkeccak.simd.bits=512 ./gradlew --no-daemon test --tests '*Keccak256SimdTest'}
 * checks the 8-lane path on any machine.
 */
class Keccak256SimdTest {

  @Test
  void lanesFollowTheVectorWidth() {
    System.out.println("Keccak256Simd: " + Keccak256Simd.describe());
    final String bits = System.getProperty(Keccak256Simd.BITS_PROPERTY);
    final int expected =
        bits == null || bits.isEmpty()
            ? LongVector.SPECIES_PREFERRED.length()
            : Integer.parseInt(bits) / Long.SIZE;
    assertThat(Keccak256Simd.LANES).isEqualTo(expected);
  }

  private static byte[] reference(final byte[] in, final int off, final int len) {
    final KeccakDigest digest = new KeccakDigest(256);
    digest.update(in, off, len);
    final byte[] out = new byte[32];
    digest.doFinal(out, 0);
    return out;
  }

  private static byte[] randomBytes(final Random random, final int len) {
    final byte[] bytes = new byte[len];
    random.nextBytes(bytes);
    return bytes;
  }

  @Test
  void nodeHashesMatchBouncyCastle() {
    final Keccak256Simd simd = new Keccak256Simd();
    final Random random = new Random(3);
    for (int prefixLen = 0; prefixLen <= Keccak256SinglePermutation.MAX_INPUT - 65; prefixLen++) {
      for (int count = 0; count <= 3 * Keccak256Simd.LANES + 1; count++) {
        final byte tag = (byte) random.nextInt();
        final byte[] prefix = randomBytes(random, prefixLen + 3);
        final byte[] lefts = randomBytes(random, 32 * count);
        final byte[] rights = randomBytes(random, 32 * count);
        // Bytes past the last digest are left alone.
        final byte[] digests = randomBytes(random, 32 * count + 32);
        final byte[] tail = Arrays.copyOfRange(digests, 32 * count, digests.length);

        simd.hashNodes(tag, prefix, prefixLen, lefts, rights, digests, count);

        for (int i = 0; i < count; i++) {
          final byte[] message = new byte[65 + prefixLen];
          message[0] = tag;
          System.arraycopy(prefix, 0, message, 1, prefixLen);
          System.arraycopy(lefts, 32 * i, message, 1 + prefixLen, 32);
          System.arraycopy(rights, 32 * i, message, 33 + prefixLen, 32);
          assertThat(Arrays.copyOfRange(digests, 32 * i, 32 * i + 32))
              .as("prefix %d, count %d, message %d", prefixLen, count, i)
              .isEqualTo(reference(message, 0, message.length));
        }
        assertThat(Arrays.copyOfRange(digests, 32 * count, digests.length)).isEqualTo(tail);
      }
    }
  }

  @Test
  void packedMessagesMatchBouncyCastleOnEveryLength() {
    final Keccak256Simd simd = new Keccak256Simd();
    final Random random = new Random(5);
    final int count = 2 * Keccak256Simd.LANES + 3;
    for (int len = 0; len <= Keccak256SinglePermutation.MAX_INPUT; len++) {
      final byte[] messages = randomBytes(random, len * count);
      final byte[] digests = new byte[32 * count];
      simd.hash(messages, len, digests, count);
      for (int i = 0; i < count; i++) {
        assertThat(Arrays.copyOfRange(digests, 32 * i, 32 * i + 32))
            .as("length %d, message %d", len, i)
            .isEqualTo(reference(messages, len * i, len));
      }
    }
  }
}
