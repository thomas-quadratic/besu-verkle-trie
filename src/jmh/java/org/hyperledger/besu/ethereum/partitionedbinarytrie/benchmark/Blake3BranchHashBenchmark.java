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

import org.hyperledger.besu.ethereum.partitionedbinarytrie.internal.hash.Blake3Hasher;
import org.hyperledger.besu.ethereum.partitionedbinarytrie.internal.hash.Blake3Simd;
import org.hyperledger.besu.ethereum.partitionedbinarytrie.trie.node.NodeHasher;

import java.util.Random;
import java.util.concurrent.TimeUnit;

import org.apache.commons.codec.digest.Blake3;
import org.bouncycastle.crypto.digests.Blake3Digest;
import org.openjdk.jmh.annotations.Benchmark;
import org.openjdk.jmh.annotations.BenchmarkMode;
import org.openjdk.jmh.annotations.Mode;
import org.openjdk.jmh.annotations.OperationsPerInvocation;
import org.openjdk.jmh.annotations.OutputTimeUnit;
import org.openjdk.jmh.annotations.Scope;
import org.openjdk.jmh.annotations.Setup;
import org.openjdk.jmh.annotations.State;
import org.openjdk.jmh.infra.Blackhole;

/**
 * One branch hash, per implementation and input, on {@value #PAIRS} random child hash pairs {@code
 * (L, R)} and split bits; scores are per hash.
 *
 * <ul>
 *   <li>{@code *Spec67}: {@code 0x01 || 00 00 || L || R}, the spec branch with an empty prefix (2
 *       compressions); 100 and 132 bytes add a longer prefix (2 and 3 compressions).
 *   <li>{@code *Keyed64}: {@code BLAKE3_keyed(K[d], L || R)} (1 compression).
 *   <li>{@code simd*}: {@link Blake3Simd}, {@value #PAIRS} messages in batches of one per lane.
 * </ul>
 *
 * <p>Scalar paths take each child hash as its own 32-byte array, as trie nodes hold them; SIMD
 * takes them packed.
 */
@State(Scope.Thread)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
public class Blake3BranchHashBenchmark {

  static final int PAIRS = 1024;

  private static final byte TAG = 0x01;

  private final byte[][] lefts = new byte[PAIRS][32];
  private final byte[][] rights = new byte[PAIRS][32];
  private final int[] splits = new int[PAIRS];
  private final byte[] packedLefts = new byte[32 * PAIRS];
  private final byte[] packedRights = new byte[32 * PAIRS];
  private final byte[] packedDigests = new byte[32 * PAIRS];
  private final byte[] digest = new byte[32];

  /** Encoded prefixes making 67-, 100- and 132-byte spec inputs: 2, 35 and 67 bytes. */
  private final byte[] encoding67 = new byte[2];

  private final byte[] encoding100 = new byte[35];
  private final byte[] encoding132 = new byte[67];

  private final byte[] keys = NodeHasher.BranchKeys.TABLE;
  private final int[] keyWords = Blake3Simd.keyWords(keys);
  private final Blake3Simd simd = new Blake3Simd();
  private final Blake3Digest bouncyCastle = new Blake3Digest(256);
  private final Blake3 commonsCodec = Blake3.initHash();

  @Setup
  public void setUp() {
    final Random random = new Random(42);
    for (int i = 0; i < PAIRS; i++) {
      random.nextBytes(lefts[i]);
      random.nextBytes(rights[i]);
      System.arraycopy(lefts[i], 0, packedLefts, 32 * i, 32);
      System.arraycopy(rights[i], 0, packedRights, 32 * i, 32);
      splits[i] = random.nextInt(NodeHasher.BRANCH_KEY_COUNT);
    }
    random.nextBytes(encoding100);
    random.nextBytes(encoding132);
    encoding100[0] = 1; // 264 bits
    encoding100[1] = 8;
    encoding132[0] = 2; // 520 bits
    encoding132[1] = 8;
  }

  @Benchmark
  @OperationsPerInvocation(PAIRS)
  public void commonsCodecSpec67(final Blackhole blackhole) {
    final byte[] header = {TAG, 0, 0};
    for (int i = 0; i < PAIRS; i++) {
      commonsCodec.reset();
      commonsCodec.update(header).update(lefts[i]).update(rights[i]);
      final byte[] out = new byte[32];
      commonsCodec.doFinalize(out);
      blackhole.consume(out);
    }
  }

  @Benchmark
  @OperationsPerInvocation(PAIRS)
  public void bouncyCastleSpec67(final Blackhole blackhole) {
    for (int i = 0; i < PAIRS; i++) {
      bouncyCastle.update(TAG);
      bouncyCastle.update(encoding67, 0, 2);
      bouncyCastle.update(lefts[i], 0, 32);
      bouncyCastle.update(rights[i], 0, 32);
      final byte[] out = new byte[32];
      bouncyCastle.doFinal(out, 0);
      blackhole.consume(out);
    }
  }

  @Benchmark
  @OperationsPerInvocation(PAIRS)
  public void singleChunkSpec67(final Blackhole blackhole) {
    singleChunk(encoding67, blackhole);
  }

  @Benchmark
  @OperationsPerInvocation(PAIRS)
  public void singleChunkSpec100(final Blackhole blackhole) {
    singleChunk(encoding100, blackhole);
  }

  @Benchmark
  @OperationsPerInvocation(PAIRS)
  public void singleChunkSpec132(final Blackhole blackhole) {
    singleChunk(encoding132, blackhole);
  }

  /** The general single-chunk path in keyed mode, through the per-thread digest. */
  @Benchmark
  @OperationsPerInvocation(PAIRS)
  public void singleChunkKeyed64(final Blackhole blackhole) {
    for (int i = 0; i < PAIRS; i++) {
      blackhole.consume(
          Blake3Hasher.keyedHash(
              keys, NodeHasher.BranchKeys.offset(splits[i]), lefts[i], 0, rights[i], 0));
    }
  }

  /** One compression, nothing allocated. */
  @Benchmark
  @OperationsPerInvocation(PAIRS)
  public byte[] oneBlockKeyed64() {
    for (int i = 0; i < PAIRS; i++) {
      Blake3Hasher.keyedHash64(
          keys, NodeHasher.BranchKeys.offset(splits[i]), lefts[i], 0, rights[i], 0, digest, 0);
    }
    return digest;
  }

  /** One compression into a new array, as a trie node keeps its hash. */
  @Benchmark
  @OperationsPerInvocation(PAIRS)
  public void oneBlockKeyed64Allocating(final Blackhole blackhole) {
    for (int i = 0; i < PAIRS; i++) {
      final byte[] out = new byte[32];
      Blake3Hasher.keyedHash64(
          keys, NodeHasher.BranchKeys.offset(splits[i]), lefts[i], 0, rights[i], 0, out, 0);
      blackhole.consume(out);
    }
  }

  @Benchmark
  @OperationsPerInvocation(PAIRS)
  public byte[] simdKeyed64() {
    simd.keyedHash64(keyWords, splits, packedLefts, packedRights, packedDigests, PAIRS);
    return packedDigests;
  }

  @Benchmark
  @OperationsPerInvocation(PAIRS)
  public byte[] simdSpec67() {
    simd.hash67(TAG, null, packedLefts, packedRights, packedDigests, PAIRS);
    return packedDigests;
  }

  private void singleChunk(final byte[] encoding, final Blackhole blackhole) {
    for (int i = 0; i < PAIRS; i++) {
      blackhole.consume(
          Blake3Hasher.hash(TAG, encoding, 0, encoding.length, lefts[i], 0, 32, rights[i], 0, 32));
    }
  }
}
