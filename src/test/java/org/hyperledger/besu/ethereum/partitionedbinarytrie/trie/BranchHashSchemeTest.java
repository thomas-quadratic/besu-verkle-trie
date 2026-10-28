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

import static org.assertj.core.api.Assertions.assertThat;

import org.hyperledger.besu.ethereum.partitionedbinarytrie.trie.factory.NodeLoaderMock;
import org.hyperledger.besu.ethereum.partitionedbinarytrie.trie.factory.NodeUpdaterMock;
import org.hyperledger.besu.ethereum.partitionedbinarytrie.trie.factory.PartitionedBinaryTrieFactory;
import org.hyperledger.besu.ethereum.partitionedbinarytrie.trie.node.BranchNode;
import org.hyperledger.besu.ethereum.partitionedbinarytrie.trie.node.LeafNode;
import org.hyperledger.besu.ethereum.partitionedbinarytrie.trie.node.NodeHasher.HashCounts;
import org.hyperledger.besu.ethereum.partitionedbinarytrie.trie.node.TrieNode;
import org.hyperledger.besu.ethereum.partitionedbinarytrie.trie.reference.SchemeReference;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.concurrent.ForkJoinPool;

import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

/**
 * Every {@link BranchHashScheme} against {@link SchemeReference}, which builds the root from the
 * sorted key set, over random inserts and deletes of {@link RealisticKeys}; and the branch hashes
 * that context-free schemes keep when a branch's prefix grows or shrinks.
 */
class BranchHashSchemeTest {

  private static final ForkJoinPool POOL = new ForkJoinPool(4);

  @AfterAll
  static void shutdownPool() {
    POOL.shutdown();
  }

  @Test
  void specIsTheDefault() {
    assertThat(new PartitionedBinaryTrie().branchHashScheme()).isEqualTo(BranchHashScheme.SPEC);
    final Map<Bytes, byte[]> model = randomEntries(new Random(0), RealisticKeys.distinct(0, 300));
    final PartitionedBinaryTrie byDefault = new PartitionedBinaryTrie();
    final PartitionedBinaryTrie spec = new PartitionedBinaryTrie(BranchHashScheme.SPEC);
    model.forEach((key, value) -> byDefault.put(key.toArrayUnsafe(), key.size(), value));
    model.forEach((key, value) -> spec.put(key.toArrayUnsafe(), key.size(), value));
    assertThat(byDefault.getRootHash()).isEqualTo(spec.getRootHash());
  }

  @Test
  void schemesGiveDifferentRoots() {
    final Map<Bytes, byte[]> model = randomEntries(new Random(1), RealisticKeys.distinct(1, 50));
    assertThat(
            Arrays.stream(BranchHashScheme.values())
                .map(scheme -> Bytes.wrap(SchemeReference.root(scheme, model)))
                .distinct()
                .count())
        .isEqualTo(BranchHashScheme.values().length);
  }

  @ParameterizedTest
  @EnumSource(BranchHashScheme.class)
  void incrementalRootsMatchTheReference(final BranchHashScheme scheme) {
    final Random random = new Random(2);
    final byte[][] pool = RealisticKeys.distinct(2, 400);
    final PartitionedBinaryTrie trie = new PartitionedBinaryTrie(scheme);
    final Map<Bytes, byte[]> model = new HashMap<>();
    for (int op = 1; op <= 3000; op++) {
      final byte[] key = pool[random.nextInt(pool.length)];
      // Inserts slightly outnumber deletes: the trie grows, then churns.
      if (random.nextInt(5) < 3) {
        final byte[] value = randomValue(random);
        trie.put(key, key.length, value);
        model.put(Bytes.wrap(key), value);
      } else {
        trie.remove(key, key.length);
        model.remove(Bytes.wrap(key));
      }
      // Hash at irregular points, so that dirty paths of several updates are hashed together.
      if (random.nextInt(7) == 0 || op == 3000) {
        assertThat(trie.getRootHash().toArrayUnsafe())
            .as("%s after %d operations, %d keys", scheme, op, model.size())
            .isEqualTo(SchemeReference.root(scheme, model));
      }
    }
  }

  @ParameterizedTest
  @EnumSource(BranchHashScheme.class)
  void rootsDoNotDependOnHistory(final BranchHashScheme scheme) {
    final Random random = new Random(3);
    final byte[][] keys = RealisticKeys.distinct(3, 600);
    final Map<Bytes, byte[]> model = randomEntries(random, Arrays.copyOf(keys, 400));
    final byte[] expected = SchemeReference.root(scheme, model);
    final List<Bytes> order = new ArrayList<>(model.keySet());

    for (int attempt = 0; attempt < 4; attempt++) {
      Collections.shuffle(order, random);
      final PartitionedBinaryTrie trie = new PartitionedBinaryTrie(scheme);
      // Extra keys, inserted among the others and deleted again; some kept keys are deleted and
      // reinserted on the way.
      final List<byte[]> extras = new ArrayList<>(Arrays.asList(keys).subList(400, 600));
      for (final Bytes key : order) {
        trie.put(key.toArrayUnsafe(), key.size(), model.get(key));
        if (attempt > 0 && random.nextBoolean() && !extras.isEmpty()) {
          final byte[] extra = extras.removeLast();
          trie.put(extra, extra.length, randomValue(random));
          trie.getRootHash();
        }
        if (attempt > 1 && random.nextInt(4) == 0) {
          trie.remove(key.toArrayUnsafe(), key.size());
          trie.getRootHash();
          trie.put(key.toArrayUnsafe(), key.size(), model.get(key));
        }
      }
      for (int i = 400; i < 600; i++) {
        trie.remove(keys[i], keys[i].length);
        if (random.nextInt(10) == 0) {
          trie.getRootHash();
        }
      }
      assertThat(trie.getRootHash().toArrayUnsafe())
          .as("%s, attempt %d", scheme, attempt)
          .isEqualTo(expected);
    }
  }

  @ParameterizedTest
  @EnumSource(BranchHashScheme.class)
  void storedTrieMatchesTheReferenceAcrossCommitsAndReloads(final BranchHashScheme scheme) {
    final Random random = new Random(4);
    final byte[][] pool = RealisticKeys.distinct(4, 400);
    final NodeUpdaterMock storage = new NodeUpdaterMock();
    final PartitionedBinaryTrieFactory factory =
        new PartitionedBinaryTrieFactory(new NodeLoaderMock(storage), scheme);
    StoredPartitionedBinaryTrie trie = factory.create();
    final Map<Bytes, byte[]> model = new HashMap<>();
    for (int round = 0; round < 12; round++) {
      for (int op = 0; op < 150; op++) {
        final byte[] key = pool[random.nextInt(pool.length)];
        if (random.nextInt(5) < 3) {
          final byte[] value = randomValue(random);
          trie.put(key, key.length, value);
          model.put(Bytes.wrap(key), value);
        } else {
          trie.remove(key, key.length);
          model.remove(Bytes.wrap(key));
        }
      }
      trie.commit(storage);
      final Bytes32 root = trie.getRootHash();
      assertThat(root.toArrayUnsafe())
          .as("%s, round %d", scheme, round)
          .isEqualTo(SchemeReference.root(scheme, model));
      trie = factory.create(root);
      assertThat(trie.getRootHash()).isEqualTo(root);
    }
  }

  @ParameterizedTest
  @EnumSource(BranchHashScheme.class)
  void parallelTrieMatchesTheReference(final BranchHashScheme scheme) {
    final Random random = new Random(5);
    final byte[][] pool = RealisticKeys.distinct(5, 600);
    final NodeUpdaterMock storage = new NodeUpdaterMock();
    final PartitionedBinaryTrieFactory factory =
        new PartitionedBinaryTrieFactory(new NodeLoaderMock(storage), scheme);
    ParallelStoredPartitionedBinaryTrie trie = factory.createParallel(POOL);
    final Map<Bytes, byte[]> model = new HashMap<>();
    for (int round = 0; round < 8; round++) {
      final Map<Bytes, byte[]> batch = new LinkedHashMap<>();
      for (int op = 0; op < 200; op++) {
        final byte[] key = pool[random.nextInt(pool.length)];
        batch.put(Bytes.wrap(key), random.nextInt(5) < 3 ? randomValue(random) : null);
      }
      for (final Map.Entry<Bytes, byte[]> update : batch.entrySet()) {
        if (update.getValue() == null) {
          trie.remove(update.getKey());
          model.remove(update.getKey());
        } else {
          trie.put(update.getKey(), Bytes.wrap(update.getValue()));
          model.put(update.getKey(), update.getValue());
        }
      }
      final byte[] expected = SchemeReference.root(scheme, model);
      assertThat(trie.getRootHash().toArrayUnsafe())
          .as("%s, round %d", scheme, round)
          .isEqualTo(expected);
      trie.commit(storage);
      trie = factory.createParallel(Bytes32.wrap(expected), POOL);
    }
  }

  /**
   * Inserting a key that splits a branch's compressed prefix, then deleting it, changes the hashes
   * of its ancestors only. The branch whose prefix shrank, then grew back, keeps its hash under a
   * context-free scheme and is reused; under SPEC it is hashed again both times.
   */
  @ParameterizedTest
  @EnumSource(BranchHashScheme.class)
  void unrelatedInsertAndDeleteRehashOnlyAncestors(final BranchHashScheme scheme) {
    final byte[][] keys = RealisticKeys.distinct(6, 2000);
    final Map<Bytes, byte[]> model = randomEntries(new Random(6), Arrays.copyOf(keys, 1500));
    final byte[] inserted = keyBesideABranch(model, Arrays.copyOfRange(keys, 1500, 2000), false);

    final PartitionedBinaryTrie trie = new PartitionedBinaryTrie(scheme);
    model.forEach((key, value) -> trie.put(key.toArrayUnsafe(), key.size(), value));
    final Bytes32 rootBefore = trie.getRootHash();
    final Map<List<String>, Bytes> hashesBefore = subtreeHashes(trie.root);

    HashCounts start = trie.hashCounts();
    trie.put(inserted, inserted.length, Bytes32.repeat((byte) 7).toArrayUnsafe());
    trie.getRootHash();
    final HashCounts onInsert = trie.hashCounts().minus(start);
    final int branchesAbove = branchesAbove(trie.root, inserted);
    final Map<List<String>, Bytes> hashesWith = subtreeHashes(trie.root);

    start = trie.hashCounts();
    trie.remove(inserted, inserted.length);
    final Bytes32 rootAfter = trie.getRootHash();
    final HashCounts onDelete = trie.hashCounts().minus(start);

    assertThat(rootAfter).isEqualTo(rootBefore);
    assertThat(subtreeHashes(trie.root)).isEqualTo(hashesBefore);
    // Subtrees without the inserted key, by key range: unchanged, but for the branch that lost
    // part of its prefix to the new branch under SPEC.
    final String insertedHex = Bytes.wrap(inserted).toUnprefixedHexString();
    final long changed =
        hashesWith.entrySet().stream()
            .filter(entry -> !spans(entry.getKey(), insertedHex))
            .filter(entry -> !entry.getValue().equals(hashesBefore.get(entry.getKey())))
            .count();
    final boolean contextFree = scheme.isContextFree();
    assertThat(changed).isEqualTo(contextFree ? 0 : 1);

    // Insert: the new leaf, the new branch and its ancestors, plus the shortened sibling (SPEC).
    assertThat(onInsert.leafHashes()).isEqualTo(1);
    assertThat(onInsert.branchHashes()).isEqualTo(branchesAbove + (contextFree ? 0 : 1));
    assertThat(onInsert.reusedBranchHashes()).isEqualTo(contextFree ? 1 : 0);
    // Delete: the ancestors of the removed branch, plus the lengthened sibling (SPEC).
    assertThat(onDelete.leafHashes()).isZero();
    assertThat(onDelete.branchHashes()).isEqualTo(branchesAbove - 1 + (contextFree ? 0 : 1));
    assertThat(onDelete.reusedBranchHashes()).isEqualTo(contextFree ? 1 : 0);
  }

  /**
   * As above, from storage: the sibling is a stub, whose stored hash is reused. The deleted key's
   * parent splits before the last key byte, outside any stem: a stem is stored with the hash of its
   * top node only, so the nodes inside one come back from storage without hashes.
   */
  @ParameterizedTest
  @EnumSource(BranchHashScheme.class)
  void deleteReusesTheStoredHashOfTheSibling(final BranchHashScheme scheme) {
    final byte[][] keys = RealisticKeys.distinct(7, 2000);
    final Map<Bytes, byte[]> model = randomEntries(new Random(7), Arrays.copyOf(keys, 1500));
    final byte[] deleted = keyBesideABranch(model, Arrays.copyOfRange(keys, 1500, 2000), true);
    model.put(Bytes.wrap(deleted), Bytes32.repeat((byte) 9).toArrayUnsafe());

    final NodeUpdaterMock storage = new NodeUpdaterMock();
    final PartitionedBinaryTrieFactory factory =
        new PartitionedBinaryTrieFactory(new NodeLoaderMock(storage), scheme);
    final StoredPartitionedBinaryTrie written = factory.create();
    model.forEach((key, value) -> written.put(key.toArrayUnsafe(), key.size(), value));
    written.commit(storage);

    final StoredPartitionedBinaryTrie trie = factory.create(written.getRootHash());
    trie.remove(deleted, deleted.length);
    final HashCounts counts = trie.hashCounts();
    model.remove(Bytes.wrap(deleted));

    assertThat(trie.getRootHash().toArrayUnsafe()).isEqualTo(SchemeReference.root(scheme, model));
    final HashCounts onDelete = trie.hashCounts().minus(counts);
    assertThat(onDelete.reusedBranchHashes()).isEqualTo(scheme.isContextFree() ? 1 : 0);
    if (scheme == BranchHashScheme.SPEC) {
      return;
    }
    // The same delete from a SPEC commit of the same keys hashes one branch more: the sibling.
    final NodeUpdaterMock specStorage = new NodeUpdaterMock();
    final PartitionedBinaryTrieFactory specFactory =
        new PartitionedBinaryTrieFactory(new NodeLoaderMock(specStorage), BranchHashScheme.SPEC);
    final StoredPartitionedBinaryTrie specWritten = specFactory.create();
    model.put(Bytes.wrap(deleted), Bytes32.repeat((byte) 9).toArrayUnsafe());
    model.forEach((key, value) -> specWritten.put(key.toArrayUnsafe(), key.size(), value));
    specWritten.commit(specStorage);
    final StoredPartitionedBinaryTrie specTrie = specFactory.create(specWritten.getRootHash());
    specTrie.remove(deleted, deleted.length);
    specTrie.getRootHash();
    assertThat(specTrie.hashCounts().branchHashes() - onDelete.branchHashes()).isEqualTo(1);
    assertThat(specTrie.hashCounts().reusedBranchHashes()).isZero();
  }

  /**
   * A key among {@code candidates} whose insertion into {@code model} places it beside an existing
   * branch, which then loses part of its prefix.
   *
   * @param outsideStems whether the new branch must split before the last key byte
   */
  private static byte[] keyBesideABranch(
      final Map<Bytes, byte[]> model, final byte[][] candidates, final boolean outsideStems) {
    final PartitionedBinaryTrie trie = new PartitionedBinaryTrie();
    model.forEach((key, value) -> trie.put(key.toArrayUnsafe(), key.size(), value));
    for (final byte[] candidate : candidates) {
      trie.put(candidate, candidate.length, Bytes32.repeat((byte) 1).toArrayUnsafe());
      final int split = splitBesideBranch(trie.root, candidate, 0);
      trie.remove(candidate, candidate.length);
      if (split >= 0 && (!outsideStems || split < (candidate.length - 1) * Byte.SIZE)) {
        return candidate;
      }
    }
    throw new IllegalStateException("No candidate lands beside a branch");
  }

  /** The split bit of the parent of the leaf of {@code key} if its sibling is a branch, or -1. */
  private static int splitBesideBranch(final TrieNode node, final byte[] key, final int depth) {
    final BranchNode branch = (BranchNode) node;
    final int split = depth + branch.prefixLength();
    final boolean right = bit(key, split) == 1;
    final TrieNode child = right ? branch.rightChild() : branch.leftChild();
    if (child instanceof LeafNode) {
      return (right ? branch.leftChild() : branch.rightChild()) instanceof BranchNode ? split : -1;
    }
    return splitBesideBranch(child, key, split + 1);
  }

  /** Number of branches on the path to {@code key}. */
  private static int branchesAbove(final TrieNode node, final byte[] key) {
    int count = 0;
    TrieNode current = node;
    int depth = 0;
    while (current instanceof BranchNode branch) {
      count++;
      final int split = depth + branch.prefixLength();
      current = bit(key, split) == 1 ? branch.rightChild() : branch.leftChild();
      depth = split + 1;
    }
    return count;
  }

  /** Every subtree's cached hash, by the hex of its first and last keys. */
  private static Map<List<String>, Bytes> subtreeHashes(final TrieNode root) {
    final Map<List<String>, Bytes> hashes = new HashMap<>();
    collect(root, hashes);
    return hashes;
  }

  private static String[] collect(final TrieNode node, final Map<List<String>, Bytes> hashes) {
    final String[] range;
    if (node instanceof LeafNode leaf) {
      final String key = Bytes.wrap(leaf.keyBytes()).toUnprefixedHexString();
      range = new String[] {key, key};
    } else if (node instanceof BranchNode branch) {
      final String[] left = collect(branch.leftChild(), hashes);
      final String[] right = collect(branch.rightChild(), hashes);
      range = new String[] {left[0], right[1]};
    } else {
      throw new IllegalStateException("Unexpected node " + node);
    }
    hashes.put(List.of(range[0], range[1]), Bytes.wrap(node.merkleHashBytes()));
    return range;
  }

  private static int bit(final byte[] key, final int index) {
    return (key[index >>> 3] >> (7 - (index & 7))) & 1;
  }

  private static Map<Bytes, byte[]> randomEntries(final Random random, final byte[][] keys) {
    final Map<Bytes, byte[]> entries = new HashMap<>();
    for (final byte[] key : keys) {
      entries.put(Bytes.wrap(key), randomValue(random));
    }
    return entries;
  }

  private static byte[] randomValue(final Random random) {
    final byte[] value = new byte[32];
    random.nextBytes(value);
    return value;
  }

  /**
   * Whether the subtree of keys {@code [first, last]} spans {@code keyHex}: hex orders as bytes.
   */
  private static boolean spans(final List<String> range, final String keyHex) {
    return range.get(0).compareTo(keyHex) <= 0 && keyHex.compareTo(range.get(1)) <= 0;
  }
}
