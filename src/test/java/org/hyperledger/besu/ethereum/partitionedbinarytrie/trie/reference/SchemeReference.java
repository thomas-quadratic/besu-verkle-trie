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
package org.hyperledger.besu.ethereum.partitionedbinarytrie.trie.reference;

import org.hyperledger.besu.ethereum.partitionedbinarytrie.trie.BranchHashScheme;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;

import org.apache.tuweni.bytes.Bytes;
import org.bouncycastle.crypto.digests.Blake3Digest;
import org.bouncycastle.crypto.params.Blake3Parameters;

/**
 * Root of a key set under each {@link BranchHashScheme}, by the definition: the sorted keys are
 * split recursively at the first bit where the first and last differ, and hashed with BouncyCastle.
 * Shares no code with the trie.
 */
public final class SchemeReference {

  private SchemeReference() {}

  /** Root of {@code entries} (key to 32-byte value; keys prefix-free) under {@code scheme}. */
  public static byte[] root(final BranchHashScheme scheme, final Map<Bytes, byte[]> entries) {
    if (entries.isEmpty()) {
      return new byte[32];
    }
    final List<Map.Entry<byte[], byte[]>> sorted = new ArrayList<>();
    entries.forEach((key, value) -> sorted.add(Map.entry(key.toArray(), value)));
    sorted.sort((a, b) -> Arrays.compareUnsigned(a.getKey(), b.getKey()));
    return hash(scheme, sorted, 0, sorted.size(), 0);
  }

  /** Hash of the subtree of {@code sorted[from, to)}, which starts at bit {@code depth}. */
  private static byte[] hash(
      final BranchHashScheme scheme,
      final List<Map.Entry<byte[], byte[]>> sorted,
      final int from,
      final int to,
      final int depth) {
    if (to - from == 1) {
      final Map.Entry<byte[], byte[]> leaf = sorted.get(from);
      return blake3(null, null, bytes(0x00), leaf.getKey(), leaf.getValue());
    }
    final byte[] first = sorted.get(from).getKey();
    final byte[] last = sorted.get(to - 1).getKey();
    int split = depth;
    while (bit(first, split) == bit(last, split)) {
      split++;
    }
    int middle = from;
    while (bit(sorted.get(middle).getKey(), split) == 0) {
      middle++;
    }
    final byte[] left = hash(scheme, sorted, from, middle, split + 1);
    final byte[] right = hash(scheme, sorted, middle, to, split + 1);
    final byte[] d = {(byte) (split >>> 8), (byte) split};
    return switch (scheme) {
      case SPEC -> blake3(null, null, bytes(0x01), enc(first, depth, split), left, right);
      case SPLIT_BIT -> blake3(null, null, bytes(0x01), d, left, right);
      case SPLIT_BIT_KEYED -> blake3(blake3(null, "EIP-8297 branch", d), null, left, right);
      case ABSOLUTE_PREFIX -> blake3(null, null, bytes(0x01), enc(first, 0, split), left, right);
    };
  }

  /** {@code u16be(to - from)}, then bits {@code [from, to)} of {@code key}, zero-padded. */
  private static byte[] enc(final byte[] key, final int from, final int to) {
    final int count = to - from;
    final byte[] out = new byte[2 + (count + 7) / 8];
    out[0] = (byte) (count >>> 8);
    out[1] = (byte) count;
    for (int i = 0; i < count; i++) {
      if (bit(key, from + i) == 1) {
        out[2 + i / 8] |= (byte) (0x80 >>> (i % 8));
      }
    }
    return out;
  }

  /**
   * BLAKE3 of the concatenated {@code parts}: keyed under {@code key} if given, or deriving a key
   * in {@code context} if given, plain otherwise.
   */
  private static byte[] blake3(final byte[] key, final String context, final byte[]... parts) {
    final Blake3Digest digest = new Blake3Digest(256);
    if (key != null) {
      digest.init(Blake3Parameters.key(key));
    } else if (context != null) {
      digest.init(Blake3Parameters.context(context.getBytes(StandardCharsets.UTF_8)));
    }
    final ByteArrayOutputStream input = new ByteArrayOutputStream();
    for (final byte[] part : parts) {
      input.writeBytes(part);
    }
    final byte[] bytes = input.toByteArray();
    digest.update(bytes, 0, bytes.length);
    final byte[] out = new byte[32];
    digest.doFinal(out, 0);
    return out;
  }

  private static int bit(final byte[] key, final int index) {
    return (key[index / 8] >> (7 - index % 8)) & 1;
  }

  private static byte[] bytes(final int b) {
    return new byte[] {(byte) b};
  }
}
