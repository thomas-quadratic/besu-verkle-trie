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

import java.util.Arrays;
import java.util.Random;

import org.junit.jupiter.api.Test;

/** {@link Blake3Simd} against BouncyCastle, for full and partial batches. */
class Blake3SimdTest {

  private final Blake3Simd simd = new Blake3Simd();

  @Test
  void keyedHashesMatchBouncyCastleWithAKeyPerLane() {
    final Random random = new Random(1);
    final byte[] keys = NodeHasher.BranchKeys.TABLE;
    final int[] keyWords = Blake3Simd.keyWords(keys);
    for (int count = 0; count <= 4 * Blake3Simd.LANES + 1; count++) {
      final byte[] lefts = randomBytes(random, 32 * count);
      final byte[] rights = randomBytes(random, 32 * count);
      final int[] splits = new int[count];
      for (int i = 0; i < count; i++) {
        splits[i] = random.nextInt(NodeHasher.BRANCH_KEY_COUNT);
      }
      // Bytes past the last digest are left alone.
      final byte[] digests = randomBytes(random, 32 * count + 32);
      final byte[] tail = Arrays.copyOfRange(digests, 32 * count, digests.length);

      simd.keyedHash64(keyWords, splits, lefts, rights, digests, count);

      for (int i = 0; i < count; i++) {
        final byte[] key = Arrays.copyOfRange(keys, 32 * splits[i], 32 * splits[i] + 32);
        assertThat(Arrays.copyOfRange(digests, 32 * i, 32 * i + 32))
            .as("count %d, message %d", count, i)
            .isEqualTo(
                Blake3KeyedAndDeriveKeyTest.referenceKeyed(key, message(null, lefts, rights, i)));
      }
      assertThat(Arrays.copyOfRange(digests, 32 * count, digests.length)).isEqualTo(tail);
    }
  }

  @Test
  void sixtySevenByteHashesMatchBouncyCastle() {
    final Random random = new Random(2);
    for (int count = 0; count <= 4 * Blake3Simd.LANES + 1; count++) {
      final byte[] lefts = randomBytes(random, 32 * count);
      final byte[] rights = randomBytes(random, 32 * count);
      final int[] words = new int[count];
      for (int i = 0; i < count; i++) {
        words[i] = random.nextInt(1 << 16);
      }
      final byte[] spec = new byte[32 * count];
      final byte[] splitBit = new byte[32 * count];

      simd.hash67((byte) 0x01, null, lefts, rights, spec, count);
      simd.hash67((byte) 0x01, words, lefts, rights, splitBit, count);

      for (int i = 0; i < count; i++) {
        assertThat(Arrays.copyOfRange(spec, 32 * i, 32 * i + 32))
            .as("count %d, empty prefix %d", count, i)
            .isEqualTo(
                Blake3KeyedAndDeriveKeyTest.referenceHash(message(new byte[3], lefts, rights, i)));
        final byte[] header = {0x01, (byte) (words[i] >>> 8), (byte) words[i]};
        assertThat(Arrays.copyOfRange(splitBit, 32 * i, 32 * i + 32))
            .as("count %d, split bit %d", count, i)
            .isEqualTo(
                Blake3KeyedAndDeriveKeyTest.referenceHash(message(header, lefts, rights, i)));
      }
    }
  }

  /** {@code header || lefts[32i, +32) || rights[32i, +32)}; a 3-byte zero header is 01 00 00. */
  private static byte[] message(
      final byte[] header, final byte[] lefts, final byte[] rights, final int i) {
    final byte[] prefix = header == null ? new byte[0] : header.clone();
    if (prefix.length == 3 && prefix[0] == 0) {
      prefix[0] = 0x01;
    }
    final byte[] out = Arrays.copyOf(prefix, prefix.length + 64);
    System.arraycopy(lefts, 32 * i, out, prefix.length, 32);
    System.arraycopy(rights, 32 * i, out, prefix.length + 32, 32);
    return out;
  }

  private static byte[] randomBytes(final Random random, final int length) {
    final byte[] bytes = new byte[length];
    random.nextBytes(bytes);
    return bytes;
  }
}
