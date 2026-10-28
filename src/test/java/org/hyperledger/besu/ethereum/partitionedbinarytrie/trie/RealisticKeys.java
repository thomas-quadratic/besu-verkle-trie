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
package org.hyperledger.besu.ethereum.partitionedbinarytrie.trie;

import org.hyperledger.besu.ethereum.partitionedbinarytrie.keys.TrieKeyDerivation;
import org.hyperledger.besu.ethereum.partitionedbinarytrie.params.EmbeddingParameters;

import java.util.ArrayDeque;
import java.util.HashSet;
import java.util.Random;
import java.util.Set;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.apache.tuweni.units.bigints.UInt256;

/**
 * Trie keys derived as EIP-8297 does, in the clusters real state has: account headers (basic data,
 * and often a code hash in the same stem), storage slots in runs of neighbours (66-byte keys in the
 * storage zone, or 34-byte keys in the header stem for the first slots) and code chunks.
 *
 * <p>About half the keys are storage keys. Deterministic for a seed.
 */
public final class RealisticKeys {

  private final Random random;
  private final ArrayDeque<byte[]> pending = new ArrayDeque<>();

  public RealisticKeys(final long seed) {
    this.random = new Random(seed);
  }

  /** {@code count} distinct keys of the generator seeded with {@code seed}. */
  public static byte[][] distinct(final long seed, final int count) {
    final RealisticKeys generator = new RealisticKeys(seed);
    final Set<Bytes> seen = new HashSet<>();
    final byte[][] keys = new byte[count][];
    int n = 0;
    while (n < count) {
      final byte[] key = generator.next();
      if (seen.add(Bytes.wrap(key))) {
        keys[n++] = key;
      }
    }
    return keys;
  }

  /** The next key; keys of a cluster come in a row. */
  public byte[] next() {
    while (pending.isEmpty()) {
      refill();
    }
    return pending.poll();
  }

  private void refill() {
    final Bytes32 address = TrieKeyDerivation.address20ToAddress32(randomBytes(20));
    final int kind = random.nextInt(10);
    if (kind < 4) {
      add(TrieKeyDerivation.getTreeKeyForBasicData(address));
      if (random.nextBoolean()) {
        add(TrieKeyDerivation.getTreeKeyForCodeHash(address));
      }
    } else if (kind < 9) {
      final Bytes32 addressKeyHash = TrieKeyDerivation.keyHash(address);
      final int runs = 1 + random.nextInt(3);
      for (int run = 0; run < runs; run++) {
        // Low slots (Solidity's first variables) land in the account header stem.
        final UInt256 first =
            random.nextInt(5) == 0
                ? UInt256.valueOf(random.nextInt(EmbeddingParameters.HEADER_STORAGE_SLOTS - 3))
                : UInt256.fromBytes(Bytes32.wrap(randomBytes(32)));
        final int length = 1 + random.nextInt(3);
        for (int i = 0; i < length; i++) {
          add(
              TrieKeyDerivation.getTreeKeyForStorageSlot(
                  address, addressKeyHash, first.add(UInt256.valueOf(i))));
        }
      }
    } else {
      final Bytes32 codeHash = Bytes32.wrap(randomBytes(32));
      final int chunks = 1 + random.nextInt(8);
      for (int i = 0; i < chunks; i++) {
        add(TrieKeyDerivation.getTreeKeyForCodeChunk(codeHash, i));
      }
    }
  }

  private void add(final Bytes key) {
    pending.add(key.toArray());
  }

  private Bytes randomBytes(final int length) {
    final byte[] bytes = new byte[length];
    random.nextBytes(bytes);
    return Bytes.wrap(bytes);
  }
}
