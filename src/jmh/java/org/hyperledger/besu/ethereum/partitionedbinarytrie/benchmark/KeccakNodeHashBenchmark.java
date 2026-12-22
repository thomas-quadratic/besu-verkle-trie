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

import org.hyperledger.besu.crypto.Hash;
import org.hyperledger.besu.ethereum.partitionedbinarytrie.internal.hash.Blake3Hasher;
import org.hyperledger.besu.ethereum.partitionedbinarytrie.internal.hash.Keccak256LaneComplementing;
import org.hyperledger.besu.ethereum.partitionedbinarytrie.internal.hash.Keccak256Simd;
import org.hyperledger.besu.ethereum.partitionedbinarytrie.internal.hash.Keccak256SinglePermutation;

import java.util.Arrays;
import java.util.Random;
import java.util.concurrent.TimeUnit;

import org.apache.tuweni.bytes.Bytes;
import org.bouncycastle.crypto.digests.KeccakDigest;
import org.openjdk.jmh.annotations.Benchmark;
import org.openjdk.jmh.annotations.BenchmarkMode;
import org.openjdk.jmh.annotations.Fork;
import org.openjdk.jmh.annotations.Measurement;
import org.openjdk.jmh.annotations.Mode;
import org.openjdk.jmh.annotations.OperationsPerInvocation;
import org.openjdk.jmh.annotations.OutputTimeUnit;
import org.openjdk.jmh.annotations.Param;
import org.openjdk.jmh.annotations.Scope;
import org.openjdk.jmh.annotations.Setup;
import org.openjdk.jmh.annotations.State;
import org.openjdk.jmh.annotations.Warmup;
import org.openjdk.jmh.infra.Blackhole;

/**
 * One PBT node hash, {@code H(tag || prefix || L || R)}, at the input sizes the PBT produces: 67
 * bytes (account leaf or SPEC branch with a short prefix), 99 (storage leaf) and 133 (longest SPEC
 * branch). Keccak-256 through BouncyCastle (as the Keccak benchmark build hashes today), through
 * the single-permutation path, its lane-complemented variant and the Vector API batch, with the
 * deployed single-chunk BLAKE3 as the reference. The scalar paths return each digest in a new
 * array, as a trie node keeps it; the batch writes them into one packed array.
 *
 * <p>The batch uses the preferred vector width. To compare widths on an AVX-512 machine, run the
 * SIMD benchmarks once with {@code -jvmArgsAppend -Dkeccak.simd.bits=256} and once with {@code
 * =512}.
 */
@State(Scope.Thread)
// The vector module is in the class so a command-line -jvmArgsAppend (e.g. the vector width)
// cannot drop it. Run lengths match the Gradle jmh block: ~25 s per case, ~12 min for the class
// run from the jar, instead of JMH's defaults (5 forks x 10 iterations x 10 s, ~500 s per case).
@Fork(value = 3, jvmArgsPrepend = "--add-modules=jdk.incubator.vector")
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
public class KeccakNodeHashBenchmark {

  static final int PAIRS = 1024;

  private static final byte TAG = 0x01;

  @Param({"67", "99", "133"})
  public int size;

  private final byte[][] lefts = new byte[PAIRS][32];
  private final byte[][] rights = new byte[PAIRS][32];
  private final byte[] packedLefts = new byte[32 * PAIRS];
  private final byte[] packedRights = new byte[32 * PAIRS];
  private final byte[] packedDigests = new byte[32 * PAIRS];
  private byte[] prefix;
  private byte[] packedMessages;
  private final Keccak256Simd simd = new Keccak256Simd();
  private final KeccakDigest bouncyCastle = new KeccakDigest(256);

  @Setup
  public void setUp() {
    // Width set by -Dkeccak.simd.bits (pass it with -jvmArgsAppend); shown here so each run's
    // log says which one it measured.
    System.out.println("# Keccak256Simd: " + Keccak256Simd.describe());
    final Random random = new Random(42);
    for (int i = 0; i < PAIRS; i++) {
      random.nextBytes(lefts[i]);
      random.nextBytes(rights[i]);
      System.arraycopy(lefts[i], 0, packedLefts, 32 * i, 32);
      System.arraycopy(rights[i], 0, packedRights, 32 * i, 32);
    }
    prefix = new byte[size - 65];
    random.nextBytes(prefix);
    packedMessages = new byte[size * PAIRS];
    for (int i = 0; i < PAIRS; i++) {
      final int off = size * i;
      packedMessages[off] = TAG;
      System.arraycopy(prefix, 0, packedMessages, off + 1, prefix.length);
      System.arraycopy(lefts[i], 0, packedMessages, off + 1 + prefix.length, 32);
      System.arraycopy(rights[i], 0, packedMessages, off + 33 + prefix.length, 32);
    }
    simd.hashNodes(TAG, prefix, prefix.length, packedLefts, packedRights, packedDigests, PAIRS);
    final byte[] besu = Hash.keccak256(Bytes.wrap(packedMessages, 0, size)).toArrayUnsafe();
    final byte[] ours =
        Keccak256SinglePermutation.hash(
            TAG, prefix, 0, prefix.length, lefts[0], 0, 32, rights[0], 0, 32);
    if (!Arrays.equals(besu, ours)) {
      throw new IllegalStateException("Hash.keccak256 and Keccak256SinglePermutation disagree");
    }
  }

  /**
   * Besu's {@link Hash#keccak256}, called as Besu code builds an input: a lazy concatenation of
   * wrapped arrays. Each call clones a JCA {@code MessageDigest} (BouncyCastle's Keccak underneath)
   * and wraps the digest in a {@code Bytes32}.
   */
  @Benchmark
  @OperationsPerInvocation(PAIRS)
  public void keccakBesuHash(final Blackhole blackhole) {
    final Bytes tagAndPrefix = Bytes.concatenate(Bytes.of(TAG), Bytes.wrap(prefix));
    for (int i = 0; i < PAIRS; i++) {
      blackhole.consume(
          Hash.keccak256(
              Bytes.concatenate(tagAndPrefix, Bytes.wrap(lefts[i]), Bytes.wrap(rights[i]))));
    }
  }

  /** {@link #keccakBesuHash} on pre-assembled messages, without building the input. */
  @Benchmark
  @OperationsPerInvocation(PAIRS)
  public void keccakBesuHashPacked(final Blackhole blackhole) {
    for (int i = 0; i < PAIRS; i++) {
      blackhole.consume(Hash.keccak256(Bytes.wrap(packedMessages, size * i, size)));
    }
  }

  @Benchmark
  @OperationsPerInvocation(PAIRS)
  public void keccakBouncyCastle(final Blackhole blackhole) {
    for (int i = 0; i < PAIRS; i++) {
      bouncyCastle.update(TAG);
      bouncyCastle.update(prefix, 0, prefix.length);
      bouncyCastle.update(lefts[i], 0, 32);
      bouncyCastle.update(rights[i], 0, 32);
      final byte[] out = new byte[32];
      bouncyCastle.doFinal(out, 0);
      blackhole.consume(out);
    }
  }

  @Benchmark
  @OperationsPerInvocation(PAIRS)
  public void keccakSinglePermutation(final Blackhole blackhole) {
    for (int i = 0; i < PAIRS; i++) {
      blackhole.consume(
          Keccak256SinglePermutation.hash(
              TAG, prefix, 0, prefix.length, lefts[i], 0, 32, rights[i], 0, 32));
    }
  }

  @Benchmark
  @OperationsPerInvocation(PAIRS)
  public void keccakLaneComplementing(final Blackhole blackhole) {
    for (int i = 0; i < PAIRS; i++) {
      blackhole.consume(
          Keccak256LaneComplementing.hash(
              TAG, prefix, 0, prefix.length, lefts[i], 0, 32, rights[i], 0, 32));
    }
  }

  /** {@link Keccak256Simd#LANES} hashes per permutation, into one packed digest array. */
  @Benchmark
  @OperationsPerInvocation(PAIRS)
  public byte[] keccakSimd() {
    simd.hashNodes(TAG, prefix, prefix.length, packedLefts, packedRights, packedDigests, PAIRS);
    return packedDigests;
  }

  /** Staging and write-back of {@link #keccakSimd}, without the permutation. */
  @Benchmark
  @OperationsPerInvocation(PAIRS)
  public byte[] keccakSimdStagingOnly() {
    simd.stageNodesOnly(
        TAG, prefix, prefix.length, packedLefts, packedRights, packedDigests, PAIRS);
    return packedDigests;
  }

  /**
   * The permutations of {@link #keccakSimd} alone, per hash: one permutation per {@link
   * Keccak256Simd#LANES} hashes.
   */
  @Benchmark
  @OperationsPerInvocation(PAIRS)
  public long keccakSimdPermutationOnly() {
    return simd.permuteOnly(PAIRS / Keccak256Simd.LANES);
  }

  /** Scalar baseline without allocation: pre-assembled messages, packed digests. */
  @Benchmark
  @OperationsPerInvocation(PAIRS)
  public byte[] keccakSinglePermutationPacked() {
    for (int i = 0; i < PAIRS; i++) {
      Keccak256SinglePermutation.hash(packedMessages, size * i, size, packedDigests, 32 * i);
    }
    return packedDigests;
  }

  @Benchmark
  @OperationsPerInvocation(PAIRS)
  public void blake3SingleChunk(final Blackhole blackhole) {
    for (int i = 0; i < PAIRS; i++) {
      blackhole.consume(
          Blake3Hasher.hash(TAG, prefix, 0, prefix.length, lefts[i], 0, 32, rights[i], 0, 32));
    }
  }
}
