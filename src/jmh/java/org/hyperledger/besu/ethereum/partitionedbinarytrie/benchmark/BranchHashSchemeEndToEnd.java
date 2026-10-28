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
package org.hyperledger.besu.ethereum.partitionedbinarytrie.benchmark;

import org.hyperledger.besu.ethereum.partitionedbinarytrie.trie.BranchHashScheme;
import org.hyperledger.besu.ethereum.partitionedbinarytrie.trie.PartitionedBinaryTrie;
import org.hyperledger.besu.ethereum.partitionedbinarytrie.trie.RealisticKeys;
import org.hyperledger.besu.ethereum.partitionedbinarytrie.trie.node.NodeHasher.HashCounts;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Random;

/**
 * Root computation per branch hash scheme, in memory: a trie of N {@link RealisticKeys} (about half
 * of them 66-byte storage keys), then blocks of K random operations, 60% value updates, 20% inserts
 * and 20% deletes, each followed by a timed root recompute.
 *
 * <p>Run one scheme per JVM, so that no scheme's profile shapes another's code: {@code ./gradlew
 * pbtEndToEnd --args='SCHEME N [K] [BLOCKS] [WARMUP_BLOCKS]'}. Prints one summary line.
 */
public final class BranchHashSchemeEndToEnd {

  private BranchHashSchemeEndToEnd() {}

  public static void main(final String[] args) {
    final BranchHashScheme scheme = BranchHashScheme.valueOf(args[0]);
    final int n = Integer.parseInt(args[1]);
    final int k = args.length > 2 ? Integer.parseInt(args[2]) : 10_000;
    final int blocks = args.length > 3 ? Integer.parseInt(args[3]) : 20;
    final int warmupBlocks = args.length > 4 ? Integer.parseInt(args[4]) : 3;

    final RealisticKeys generator = new RealisticKeys(2026);
    final Random random = new Random(8297);
    final List<byte[]> live = new ArrayList<>(n + blocks * k);
    for (int i = 0; i < n; i++) {
      live.add(generator.next());
    }

    final PartitionedBinaryTrie trie = new PartitionedBinaryTrie(scheme);
    long start = System.nanoTime();
    for (final byte[] key : live) {
      trie.put(key, key.length, value(random));
    }
    final long insertNanos = System.nanoTime() - start;
    start = System.nanoTime();
    trie.getRootHash();
    final long buildRootNanos = System.nanoTime() - start;
    final HashCounts build = trie.hashCounts();

    final long[] rootNanos = new long[blocks];
    HashCounts blockTotal = new HashCounts(0, 0, 0, 0);
    for (int block = -warmupBlocks; block < blocks; block++) {
      for (int op = 0; op < k; op++) {
        final int kind = random.nextInt(10);
        if (kind < 6) {
          final byte[] key = live.get(random.nextInt(live.size()));
          trie.put(key, key.length, value(random));
        } else if (kind < 8) {
          final byte[] key = generator.next();
          live.add(key);
          trie.put(key, key.length, value(random));
        } else {
          final int index = random.nextInt(live.size());
          final byte[] key = live.get(index);
          live.set(index, live.getLast());
          live.removeLast();
          trie.remove(key, key.length);
        }
      }
      final HashCounts before = trie.hashCounts();
      start = System.nanoTime();
      trie.getRootHash();
      final long nanos = System.nanoTime() - start;
      if (block >= 0) {
        rootNanos[block] = nanos;
        final HashCounts counts = trie.hashCounts().minus(before);
        blockTotal =
            new HashCounts(
                blockTotal.leafHashes() + counts.leafHashes(),
                blockTotal.branchHashes() + counts.branchHashes(),
                blockTotal.reusedBranchHashes() + counts.reusedBranchHashes(),
                blockTotal.compressions() + counts.compressions());
      }
    }
    Arrays.sort(rootNanos);

    System.out.printf(
        Locale.ROOT,
        "RESULT scheme=%s n=%d build: insert_s=%.2f root_ms=%.1f leaf=%d branch=%d compressions=%d"
            + " ns_per_hash=%.1f | block k=%d x%d: root_ms median=%.2f min=%.2f max=%.2f"
            + " leaf=%.0f branch=%.0f reused=%.1f compressions=%.0f ns_per_hash=%.1f%n",
        scheme,
        n,
        insertNanos / 1e9,
        buildRootNanos / 1e6,
        build.leafHashes(),
        build.branchHashes(),
        build.compressions(),
        (double) buildRootNanos / (build.leafHashes() + build.branchHashes()),
        k,
        blocks,
        rootNanos[blocks / 2] / 1e6,
        rootNanos[0] / 1e6,
        rootNanos[blocks - 1] / 1e6,
        (double) blockTotal.leafHashes() / blocks,
        (double) blockTotal.branchHashes() / blocks,
        (double) blockTotal.reusedBranchHashes() / blocks,
        (double) blockTotal.compressions() / blocks,
        (double) rootNanos[blocks / 2]
            / ((double) (blockTotal.leafHashes() + blockTotal.branchHashes()) / blocks));
  }

  private static byte[] value(final Random random) {
    final byte[] value = new byte[32];
    random.nextBytes(value);
    return value;
  }
}
