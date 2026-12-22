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

import static jdk.incubator.vector.VectorOperators.AND_NOT;
import static jdk.incubator.vector.VectorOperators.ROL;
import static jdk.incubator.vector.VectorOperators.XOR;

import java.lang.invoke.MethodHandles;
import java.lang.invoke.VarHandle;
import java.nio.ByteOrder;
import java.util.Arrays;

import jdk.incubator.vector.LongVector;
import jdk.incubator.vector.VectorSpecies;

/**
 * Keccak-256 of independent messages at once, one per 64-bit vector lane (4 with 256-bit vectors, 8
 * with 512-bit ones), each at most {@link Keccak256SinglePermutation#MAX_INPUT} bytes so that it is
 * a single keccak-f[1600] permutation.
 *
 * <p>The vector width is {@link LongVector#SPECIES_PREFERRED} unless the system property {@value
 * #BITS_PROPERTY} sets it (128, 256 or 512), e.g. {@code -Dkeccak.simd.bits=256} on an AVX-512
 * machine to compare 4 against 8 lanes. It is read once into a {@code static final} species: C2
 * only compiles vector operations to vector instructions when the species is a constant. A width
 * above the hardware's runs correctly, on the Vector API's slow Java fallback.
 *
 * <p>Each message is padded into a 136-byte block and its 17 rate lanes are transposed into a
 * lane-major array, lane {@code j} of message {@code i} at {@code j * LANES + i}, so a vector holds
 * one state lane of every message. The permutation mirrors {@link Keccak256SinglePermutation} on
 * vectors: rotations are {@code ROL}, chi's {@code ~b & c} is {@code AND_NOT}. A last partial batch
 * runs with idle lanes.
 *
 * <p>The Vector API is incubating and needs {@code --add-modules jdk.incubator.vector} to compile
 * and run, so this lives with the tests and benchmarks, not in the library. Not thread-safe.
 */
public final class Keccak256Simd {

  /** System property selecting the vector width in bits; unset means the preferred width. */
  public static final String BITS_PROPERTY = "keccak.simd.bits";

  private static final VectorSpecies<Long> SPECIES = species(System.getProperty(BITS_PROPERTY));

  /** Messages hashed per batch. */
  public static final int LANES = SPECIES.length();

  private static final int RATE = 136;

  private static final VarHandle LE_LONG =
      MethodHandles.byteArrayViewVarHandle(long[].class, ByteOrder.LITTLE_ENDIAN);

  private static final long[] RC = {
    0x0000000000000001L,
    0x0000000000008082L,
    0x800000000000808AL,
    0x8000000080008000L,
    0x000000000000808BL,
    0x0000000080000001L,
    0x8000000080008081L,
    0x8000000000008009L,
    0x000000000000008AL,
    0x0000000000000088L,
    0x0000000080008009L,
    0x000000008000000AL,
    0x000000008000808BL,
    0x800000000000008BL,
    0x8000000000008089L,
    0x8000000000008003L,
    0x8000000000008002L,
    0x8000000000000080L,
    0x000000000000800AL,
    0x800000008000000AL,
    0x8000000080008081L,
    0x8000000000008080L,
    0x0000000080000001L,
    0x8000000080008008L
  };

  private final byte[] block = new byte[RATE];

  /** The 17 rate lanes of a batch, lane-major. */
  private final long[] words = new long[17 * LANES];

  /** The 4 digest lanes of a batch, lane-major. */
  private final long[] digestWords = new long[4 * LANES];

  /**
   * Hashes {@code count} messages {@code tag || prefix[0..prefixLen) || L_i || R_i}, the node shape
   * of the PBT, with {@code L_i} and {@code R_i} the 32-byte children at {@code 32 * i} in {@code
   * lefts} and {@code rights}.
   *
   * @param digests receives digest {@code i} at {@code 32 * i}
   */
  public void hashNodes(
      final byte tag,
      final byte[] prefix,
      final int prefixLen,
      final byte[] lefts,
      final byte[] rights,
      final byte[] digests,
      final int count) {
    final int len = 65 + prefixLen;
    checkLength(len);
    for (int base = 0; base < count; base += LANES) {
      final int active = Math.min(LANES, count - base);
      for (int lane = 0; lane < LANES; lane++) {
        if (lane < active) {
          final int i = base + lane;
          block[0] = tag;
          System.arraycopy(prefix, 0, block, 1, prefixLen);
          System.arraycopy(lefts, 32 * i, block, 1 + prefixLen, 32);
          System.arraycopy(rights, 32 * i, block, 33 + prefixLen, 32);
          stage(len, lane);
        } else {
          clearLane(lane);
        }
      }
      permute();
      writeDigests(digests, base, active);
    }
  }

  /**
   * Hashes {@code count} messages of {@code len} bytes each, message {@code i} at {@code len * i}
   * in {@code messages}.
   *
   * @param digests receives digest {@code i} at {@code 32 * i}
   */
  public void hash(final byte[] messages, final int len, final byte[] digests, final int count) {
    checkLength(len);
    for (int base = 0; base < count; base += LANES) {
      final int active = Math.min(LANES, count - base);
      for (int lane = 0; lane < LANES; lane++) {
        if (lane < active) {
          System.arraycopy(messages, len * (base + lane), block, 0, len);
          stage(len, lane);
        } else {
          clearLane(lane);
        }
      }
      permute();
      writeDigests(digests, base, active);
    }
  }

  /**
   * Benchmark hook: {@link #hashNodes} without the permutation, so only the message assembly,
   * padding, transposition and digest write-back. The digests it writes are not valid.
   */
  public void stageNodesOnly(
      final byte tag,
      final byte[] prefix,
      final int prefixLen,
      final byte[] lefts,
      final byte[] rights,
      final byte[] digests,
      final int count) {
    final int len = 65 + prefixLen;
    checkLength(len);
    for (int base = 0; base < count; base += LANES) {
      final int active = Math.min(LANES, count - base);
      for (int lane = 0; lane < LANES; lane++) {
        if (lane < active) {
          final int i = base + lane;
          block[0] = tag;
          System.arraycopy(prefix, 0, block, 1, prefixLen);
          System.arraycopy(lefts, 32 * i, block, 1 + prefixLen, 32);
          System.arraycopy(rights, 32 * i, block, 33 + prefixLen, 32);
          stage(len, lane);
        } else {
          clearLane(lane);
        }
      }
      writeDigests(digests, base, active);
    }
  }

  /**
   * Benchmark hook: {@code batches} permutations of whatever is staged, without staging or
   * write-back. Each batch hashes {@link #LANES} messages.
   *
   * @return one digest word, so the work cannot be dropped
   */
  public long permuteOnly(final int batches) {
    long sink = 0;
    for (int b = 0; b < batches; b++) {
      permute();
      sink ^= digestWords[b & (4 * LANES - 1)];
    }
    return sink;
  }

  private static VectorSpecies<Long> species(final String bits) {
    if (bits == null || bits.isEmpty()) {
      return LongVector.SPECIES_PREFERRED;
    }
    return switch (bits) {
      case "128" -> LongVector.SPECIES_128;
      case "256" -> LongVector.SPECIES_256;
      case "512" -> LongVector.SPECIES_512;
      default ->
          throw new IllegalArgumentException(BITS_PROPERTY + " must be 128, 256 or 512: " + bits);
    };
  }

  /** The vector width in use, and whether the hardware runs it natively. */
  public static String describe() {
    final int bits = SPECIES.vectorBitSize();
    final int preferred = LongVector.SPECIES_PREFERRED.vectorBitSize();
    return bits
        + "-bit vectors, "
        + LANES
        + " lanes"
        + (bits > preferred
            ? " (above the preferred " + preferred + " bits: Java fallback, slow)"
            : "");
  }

  private static void checkLength(final int len) {
    if (len < 0 || len > Keccak256SinglePermutation.MAX_INPUT) {
      throw new IllegalArgumentException(
          "Keccak-256 single-permutation input must be at most "
              + Keccak256SinglePermutation.MAX_INPUT
              + " bytes: "
              + len);
    }
  }

  /** Pads {@code block[0..len)} and transposes its 17 rate lanes into {@code lane}. */
  private void stage(final int len, final int lane) {
    Arrays.fill(block, len, RATE, (byte) 0);
    block[len] = 0x01;
    block[RATE - 1] |= (byte) 0x80;
    for (int j = 0; j < 17; j++) {
      words[j * LANES + lane] = (long) LE_LONG.get(block, 8 * j);
    }
  }

  private void clearLane(final int lane) {
    for (int j = 0; j < 17; j++) {
      words[j * LANES + lane] = 0;
    }
  }

  private void writeDigests(final byte[] digests, final int base, final int active) {
    for (int lane = 0; lane < active; lane++) {
      final int off = 32 * (base + lane);
      for (int j = 0; j < 4; j++) {
        LE_LONG.set(digests, off + 8 * j, digestWords[j * LANES + lane]);
      }
    }
  }

  /** keccak-f[1600] on every lane of {@link #words}; lanes 0 to 3 go to {@link #digestWords}. */
  private void permute() {
    LongVector a00 = LongVector.fromArray(SPECIES, words, 0);
    LongVector a01 = LongVector.fromArray(SPECIES, words, LANES);
    LongVector a02 = LongVector.fromArray(SPECIES, words, 2 * LANES);
    LongVector a03 = LongVector.fromArray(SPECIES, words, 3 * LANES);
    LongVector a04 = LongVector.fromArray(SPECIES, words, 4 * LANES);
    LongVector a05 = LongVector.fromArray(SPECIES, words, 5 * LANES);
    LongVector a06 = LongVector.fromArray(SPECIES, words, 6 * LANES);
    LongVector a07 = LongVector.fromArray(SPECIES, words, 7 * LANES);
    LongVector a08 = LongVector.fromArray(SPECIES, words, 8 * LANES);
    LongVector a09 = LongVector.fromArray(SPECIES, words, 9 * LANES);
    LongVector a10 = LongVector.fromArray(SPECIES, words, 10 * LANES);
    LongVector a11 = LongVector.fromArray(SPECIES, words, 11 * LANES);
    LongVector a12 = LongVector.fromArray(SPECIES, words, 12 * LANES);
    LongVector a13 = LongVector.fromArray(SPECIES, words, 13 * LANES);
    LongVector a14 = LongVector.fromArray(SPECIES, words, 14 * LANES);
    LongVector a15 = LongVector.fromArray(SPECIES, words, 15 * LANES);
    LongVector a16 = LongVector.fromArray(SPECIES, words, 16 * LANES);
    final LongVector zero = LongVector.zero(SPECIES);
    LongVector a17 = zero, a18 = zero, a19 = zero, a20 = zero;
    LongVector a21 = zero, a22 = zero, a23 = zero, a24 = zero;
    for (int round = 0; round < 24; round++) {
      final LongVector c0 =
          a00.lanewise(XOR, a05).lanewise(XOR, a10).lanewise(XOR, a15).lanewise(XOR, a20);
      final LongVector c1 =
          a01.lanewise(XOR, a06).lanewise(XOR, a11).lanewise(XOR, a16).lanewise(XOR, a21);
      final LongVector c2 =
          a02.lanewise(XOR, a07).lanewise(XOR, a12).lanewise(XOR, a17).lanewise(XOR, a22);
      final LongVector c3 =
          a03.lanewise(XOR, a08).lanewise(XOR, a13).lanewise(XOR, a18).lanewise(XOR, a23);
      final LongVector c4 =
          a04.lanewise(XOR, a09).lanewise(XOR, a14).lanewise(XOR, a19).lanewise(XOR, a24);
      final LongVector d0 = c4.lanewise(XOR, c1.lanewise(ROL, 1));
      final LongVector d1 = c0.lanewise(XOR, c2.lanewise(ROL, 1));
      final LongVector d2 = c1.lanewise(XOR, c3.lanewise(ROL, 1));
      final LongVector d3 = c2.lanewise(XOR, c4.lanewise(ROL, 1));
      final LongVector d4 = c3.lanewise(XOR, c0.lanewise(ROL, 1));
      final LongVector b00 = a00.lanewise(XOR, d0);
      final LongVector b01 = a06.lanewise(XOR, d1).lanewise(ROL, 44);
      final LongVector b02 = a12.lanewise(XOR, d2).lanewise(ROL, 43);
      final LongVector b03 = a18.lanewise(XOR, d3).lanewise(ROL, 21);
      final LongVector b04 = a24.lanewise(XOR, d4).lanewise(ROL, 14);
      final LongVector b05 = a03.lanewise(XOR, d3).lanewise(ROL, 28);
      final LongVector b06 = a09.lanewise(XOR, d4).lanewise(ROL, 20);
      final LongVector b07 = a10.lanewise(XOR, d0).lanewise(ROL, 3);
      final LongVector b08 = a16.lanewise(XOR, d1).lanewise(ROL, 45);
      final LongVector b09 = a22.lanewise(XOR, d2).lanewise(ROL, 61);
      final LongVector b10 = a01.lanewise(XOR, d1).lanewise(ROL, 1);
      final LongVector b11 = a07.lanewise(XOR, d2).lanewise(ROL, 6);
      final LongVector b12 = a13.lanewise(XOR, d3).lanewise(ROL, 25);
      final LongVector b13 = a19.lanewise(XOR, d4).lanewise(ROL, 8);
      final LongVector b14 = a20.lanewise(XOR, d0).lanewise(ROL, 18);
      final LongVector b15 = a04.lanewise(XOR, d4).lanewise(ROL, 27);
      final LongVector b16 = a05.lanewise(XOR, d0).lanewise(ROL, 36);
      final LongVector b17 = a11.lanewise(XOR, d1).lanewise(ROL, 10);
      final LongVector b18 = a17.lanewise(XOR, d2).lanewise(ROL, 15);
      final LongVector b19 = a23.lanewise(XOR, d3).lanewise(ROL, 56);
      final LongVector b20 = a02.lanewise(XOR, d2).lanewise(ROL, 62);
      final LongVector b21 = a08.lanewise(XOR, d3).lanewise(ROL, 55);
      final LongVector b22 = a14.lanewise(XOR, d4).lanewise(ROL, 39);
      final LongVector b23 = a15.lanewise(XOR, d0).lanewise(ROL, 41);
      final LongVector b24 = a21.lanewise(XOR, d1).lanewise(ROL, 2);
      a00 = b00.lanewise(XOR, b02.lanewise(AND_NOT, b01));
      a01 = b01.lanewise(XOR, b03.lanewise(AND_NOT, b02));
      a02 = b02.lanewise(XOR, b04.lanewise(AND_NOT, b03));
      a03 = b03.lanewise(XOR, b00.lanewise(AND_NOT, b04));
      a04 = b04.lanewise(XOR, b01.lanewise(AND_NOT, b00));
      a05 = b05.lanewise(XOR, b07.lanewise(AND_NOT, b06));
      a06 = b06.lanewise(XOR, b08.lanewise(AND_NOT, b07));
      a07 = b07.lanewise(XOR, b09.lanewise(AND_NOT, b08));
      a08 = b08.lanewise(XOR, b05.lanewise(AND_NOT, b09));
      a09 = b09.lanewise(XOR, b06.lanewise(AND_NOT, b05));
      a10 = b10.lanewise(XOR, b12.lanewise(AND_NOT, b11));
      a11 = b11.lanewise(XOR, b13.lanewise(AND_NOT, b12));
      a12 = b12.lanewise(XOR, b14.lanewise(AND_NOT, b13));
      a13 = b13.lanewise(XOR, b10.lanewise(AND_NOT, b14));
      a14 = b14.lanewise(XOR, b11.lanewise(AND_NOT, b10));
      a15 = b15.lanewise(XOR, b17.lanewise(AND_NOT, b16));
      a16 = b16.lanewise(XOR, b18.lanewise(AND_NOT, b17));
      a17 = b17.lanewise(XOR, b19.lanewise(AND_NOT, b18));
      a18 = b18.lanewise(XOR, b15.lanewise(AND_NOT, b19));
      a19 = b19.lanewise(XOR, b16.lanewise(AND_NOT, b15));
      a20 = b20.lanewise(XOR, b22.lanewise(AND_NOT, b21));
      a21 = b21.lanewise(XOR, b23.lanewise(AND_NOT, b22));
      a22 = b22.lanewise(XOR, b24.lanewise(AND_NOT, b23));
      a23 = b23.lanewise(XOR, b20.lanewise(AND_NOT, b24));
      a24 = b24.lanewise(XOR, b21.lanewise(AND_NOT, b20));
      a00 = a00.lanewise(XOR, RC[round]);
    }
    a00.intoArray(digestWords, 0);
    a01.intoArray(digestWords, LANES);
    a02.intoArray(digestWords, 2 * LANES);
    a03.intoArray(digestWords, 3 * LANES);
  }
}
