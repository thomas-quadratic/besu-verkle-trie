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
package org.hyperledger.besu.ethereum.partitionedbinarytrie.trie.factory;

import org.hyperledger.besu.ethereum.partitionedbinarytrie.trie.BranchHashScheme;
import org.hyperledger.besu.ethereum.partitionedbinarytrie.trie.ParallelStoredPartitionedBinaryTrie;
import org.hyperledger.besu.ethereum.partitionedbinarytrie.trie.StoredPartitionedBinaryTrie;
import org.hyperledger.besu.ethereum.trie.NodeLoader;

import java.util.concurrent.ForkJoinPool;

import org.apache.tuweni.bytes.Bytes32;

/**
 * Single entry point for constructing stored partitioned binary trie instances.
 *
 * <p>Creates sequential and parallel stored tries from a shared {@link StoredTrieNodeFactory}
 * backed by the given {@link NodeLoader}.
 */
public final class PartitionedBinaryTrieFactory {

  private final StoredTrieNodeFactory nodeFactory;
  private final BranchHashScheme scheme;

  public PartitionedBinaryTrieFactory(final NodeLoader nodeLoader) {
    this(nodeLoader, BranchHashScheme.SPEC);
  }

  /** A factory whose tries hash branches under {@code scheme}. */
  public PartitionedBinaryTrieFactory(final NodeLoader nodeLoader, final BranchHashScheme scheme) {
    this.nodeFactory = new StoredTrieNodeFactory(nodeLoader);
    this.scheme = scheme;
  }

  public StoredPartitionedBinaryTrie create() {
    return new StoredPartitionedBinaryTrie(nodeFactory, scheme);
  }

  public StoredPartitionedBinaryTrie create(final Bytes32 rootHash) {
    return new StoredPartitionedBinaryTrie(nodeFactory, rootHash, scheme);
  }

  public ParallelStoredPartitionedBinaryTrie createParallel() {
    return createParallel(ParallelStoredPartitionedBinaryTrie.defaultForkJoinPool());
  }

  public ParallelStoredPartitionedBinaryTrie createParallel(final Bytes32 rootHash) {
    return createParallel(rootHash, ParallelStoredPartitionedBinaryTrie.defaultForkJoinPool());
  }

  public ParallelStoredPartitionedBinaryTrie createParallel(final ForkJoinPool forkJoinPool) {
    return new ParallelStoredPartitionedBinaryTrie(nodeFactory, forkJoinPool, scheme);
  }

  public ParallelStoredPartitionedBinaryTrie createParallel(
      final Bytes32 rootHash, final ForkJoinPool forkJoinPool) {
    return new ParallelStoredPartitionedBinaryTrie(nodeFactory, rootHash, forkJoinPool, scheme);
  }
}
