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

import java.lang.invoke.MethodHandles;
import java.lang.invoke.VarHandle;
import java.nio.ByteOrder;

import jdk.incubator.vector.IntVector;
import jdk.incubator.vector.VectorOperators;
import jdk.incubator.vector.VectorSpecies;

/**
 * BLAKE3 of independent messages at once, one per lane of {@link IntVector#SPECIES_PREFERRED}, for
 * the branch hash variants: 64-byte keyed messages ({@code BLAKE3_keyed(K[d], L || R)}, one
 * compression) and 67-byte messages ({@code tag || u16 || L || R}, two compressions).
 *
 * <p>Messages are transposed into word-major arrays, word {@code w} of lane {@code i} at {@code w *
 * LANES + i}, so a vector holds one word of every message; the compression mirrors {@link
 * Blake3SingleChunk#compress} on vectors. Per-lane keys are gathered from a word table. A last
 * partial batch runs with idle lanes.
 *
 * <p>Message words are read from memory where each is used, through {@link #SCHEDULE}, rather than
 * kept in 16 vectors permuted every round: with the 16 state vectors that is twice the 16 AVX2
 * registers, and C2 then spends the rounds moving and spilling (about 1.6 times slower). Unrolling
 * the rounds instead makes the method too large for C2 to compile at all.
 *
 * <p>The Vector API is incubating and needs {@code --add-modules jdk.incubator.vector} to compile
 * and run, so this lives with the tests and benchmarks, not in the library. Not thread-safe.
 */
public final class Blake3Simd {

  private static final VectorSpecies<Integer> SPECIES = IntVector.SPECIES_PREFERRED;

  /** Messages hashed per batch. */
  public static final int LANES = SPECIES.length();

  private static final VarHandle LE_INT =
      MethodHandles.byteArrayViewVarHandle(int[].class, ByteOrder.LITTLE_ENDIAN);

  private static final int[] IV = {
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19
  };

  private static final int KEYED_ONE_BLOCK =
      Blake3SingleChunk.CHUNK_START
          | Blake3SingleChunk.CHUNK_END
          | Blake3SingleChunk.ROOT
          | Blake3SingleChunk.KEYED_HASH;

  /** The IV in every lane, word-major. */
  private static final int[] IV_LANES = new int[8 * LANES];

  static {
    for (int w = 0; w < 8; w++) {
      for (int lane = 0; lane < LANES; lane++) {
        IV_LANES[w * LANES + lane] = IV[w];
      }
    }
  }

  /** Message word offsets per round and position, the permutation applied r times, times LANES. */
  private static final int[] SCHEDULE = new int[7 * 16];

  static {
    final int[][] order = {
      {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
      {2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8},
      {3, 4, 10, 12, 13, 2, 7, 14, 6, 5, 9, 0, 11, 15, 8, 1},
      {10, 7, 12, 9, 14, 3, 13, 15, 4, 0, 11, 2, 5, 8, 1, 6},
      {12, 13, 9, 11, 15, 10, 14, 8, 7, 2, 5, 3, 0, 1, 6, 4},
      {9, 14, 11, 5, 8, 12, 15, 1, 13, 3, 0, 10, 2, 6, 4, 7},
      {11, 15, 5, 0, 1, 9, 8, 6, 14, 10, 2, 12, 3, 4, 7, 13}
    };
    for (int r = 0; r < 7; r++) {
      for (int i = 0; i < 16; i++) {
        SCHEDULE[16 * r + i] = order[r][i] * LANES;
      }
    }
  }

  private final int[] cv = new int[8 * LANES];
  private final int[] message = new int[16 * LANES];
  private final int[] secondBlock = new int[16 * LANES];
  private final int[] out = new int[8 * LANES];
  private final int[] keyIndex = new int[LANES];

  /**
   * Converts 32-byte keys, packed, to the word table {@link #keyedHash64} gathers from.
   *
   * @param keys key {@code k} at {@code 32 * k}
   * @return key {@code k}, word {@code w} at {@code 8 * k + w}
   */
  public static int[] keyWords(final byte[] keys) {
    final int[] words = new int[keys.length / 4];
    for (int i = 0; i < words.length; i++) {
      words[i] = (int) LE_INT.get(keys, 4 * i);
    }
    return words;
  }

  /**
   * For {@code i < count}: {@code digests[32i, +32) = BLAKE3_keyed(K[keys[i]], lefts[32i, +32) ||
   * rights[32i, +32))}, {@code K[k]} being words {@code [8k, 8k + 8)} of {@code keyWords}.
   */
  public void keyedHash64(
      final int[] keyWords,
      final int[] keys,
      final byte[] lefts,
      final byte[] rights,
      final byte[] digests,
      final int count) {
    for (int base = 0; base < count; base += LANES) {
      final int lanes = Math.min(LANES, count - base);
      for (int lane = 0; lane < LANES; lane++) {
        keyIndex[lane] = lane < lanes ? 8 * keys[base + lane] : 0;
      }
      for (int w = 0; w < 8; w++) {
        IntVector.fromArray(SPECIES, keyWords, w, keyIndex, 0).intoArray(cv, w * LANES);
      }
      for (int lane = 0; lane < lanes; lane++) {
        final int off = 32 * (base + lane);
        for (int w = 0; w < 8; w++) {
          message[w * LANES + lane] = (int) LE_INT.get(lefts, off + 4 * w);
          message[(8 + w) * LANES + lane] = (int) LE_INT.get(rights, off + 4 * w);
        }
      }
      compress(cv, message, 64, KEYED_ONE_BLOCK, out);
      store(digests, base, lanes);
    }
  }

  /**
   * For {@code i < count}: {@code digests[32i, +32) = BLAKE3(tag || u16be(words[i]) || lefts[32i,
   * +32) || rights[32i, +32))}, 67 bytes in two compressions: the spec branch with an empty prefix
   * ({@code words == null}, a zero u16), or the split-bit branch.
   */
  public void hash67(
      final byte tag,
      final int[] words,
      final byte[] lefts,
      final byte[] rights,
      final byte[] digests,
      final int count) {
    for (int base = 0; base < count; base += LANES) {
      final int lanes = Math.min(LANES, count - base);
      for (int lane = 0; lane < lanes; lane++) {
        final int off = 32 * (base + lane);
        final int u16 = words == null ? 0 : words[base + lane];
        // Bytes 0..63: tag, u16 big-endian, L, R[0, 29); bytes 64..66: R[29, 32).
        int previous = (tag & 0xFF) | ((u16 >>> 8) & 0xFF) << 8 | (u16 & 0xFF) << 16;
        for (int w = 0; w < 8; w++) {
          final int word = (int) LE_INT.get(lefts, off + 4 * w);
          message[w * LANES + lane] = previous | word << 24;
          previous = word >>> 8;
        }
        for (int w = 0; w < 8; w++) {
          final int word = (int) LE_INT.get(rights, off + 4 * w);
          message[(8 + w) * LANES + lane] = previous | word << 24;
          previous = word >>> 8;
        }
        secondBlock[lane] = previous;
      }
      compress(IV_LANES, message, 64, Blake3SingleChunk.CHUNK_START, cv);
      compress(cv, secondBlock, 3, Blake3SingleChunk.CHUNK_END | Blake3SingleChunk.ROOT, out);
      store(digests, base, lanes);
    }
  }

  private void store(final byte[] digests, final int base, final int lanes) {
    for (int lane = 0; lane < lanes; lane++) {
      final int off = 32 * (base + lane);
      for (int w = 0; w < 8; w++) {
        LE_INT.set(digests, off + 4 * w, out[w * LANES + lane]);
      }
    }
  }

  /** {@link Blake3SingleChunk#compress} in every lane: word-major chaining values and messages. */
  private static void compress(
      final int[] cv, final int[] m, final int len, final int flags, final int[] out) {
    IntVector v0 = IntVector.fromArray(SPECIES, cv, 0 * LANES);
    IntVector v1 = IntVector.fromArray(SPECIES, cv, 1 * LANES);
    IntVector v2 = IntVector.fromArray(SPECIES, cv, 2 * LANES);
    IntVector v3 = IntVector.fromArray(SPECIES, cv, 3 * LANES);
    IntVector v4 = IntVector.fromArray(SPECIES, cv, 4 * LANES);
    IntVector v5 = IntVector.fromArray(SPECIES, cv, 5 * LANES);
    IntVector v6 = IntVector.fromArray(SPECIES, cv, 6 * LANES);
    IntVector v7 = IntVector.fromArray(SPECIES, cv, 7 * LANES);
    IntVector v8 = IntVector.broadcast(SPECIES, IV[0]);
    IntVector v9 = IntVector.broadcast(SPECIES, IV[1]);
    IntVector v10 = IntVector.broadcast(SPECIES, IV[2]);
    IntVector v11 = IntVector.broadcast(SPECIES, IV[3]);
    IntVector v12 = IntVector.zero(SPECIES); // chunk counter, low word
    IntVector v13 = IntVector.zero(SPECIES); // chunk counter, high word
    IntVector v14 = IntVector.broadcast(SPECIES, len);
    IntVector v15 = IntVector.broadcast(SPECIES, flags);

    for (int round = 0; round < 7; round++) {
      final int s = 16 * round;
      // Columns.
      v0 = v0.add(v4).add(IntVector.fromArray(SPECIES, m, SCHEDULE[s + 0]));
      v12 = v12.lanewise(VectorOperators.XOR, v0).lanewise(VectorOperators.ROR, 16);
      v8 = v8.add(v12);
      v4 = v4.lanewise(VectorOperators.XOR, v8).lanewise(VectorOperators.ROR, 12);
      v0 = v0.add(v4).add(IntVector.fromArray(SPECIES, m, SCHEDULE[s + 1]));
      v12 = v12.lanewise(VectorOperators.XOR, v0).lanewise(VectorOperators.ROR, 8);
      v8 = v8.add(v12);
      v4 = v4.lanewise(VectorOperators.XOR, v8).lanewise(VectorOperators.ROR, 7);

      v1 = v1.add(v5).add(IntVector.fromArray(SPECIES, m, SCHEDULE[s + 2]));
      v13 = v13.lanewise(VectorOperators.XOR, v1).lanewise(VectorOperators.ROR, 16);
      v9 = v9.add(v13);
      v5 = v5.lanewise(VectorOperators.XOR, v9).lanewise(VectorOperators.ROR, 12);
      v1 = v1.add(v5).add(IntVector.fromArray(SPECIES, m, SCHEDULE[s + 3]));
      v13 = v13.lanewise(VectorOperators.XOR, v1).lanewise(VectorOperators.ROR, 8);
      v9 = v9.add(v13);
      v5 = v5.lanewise(VectorOperators.XOR, v9).lanewise(VectorOperators.ROR, 7);

      v2 = v2.add(v6).add(IntVector.fromArray(SPECIES, m, SCHEDULE[s + 4]));
      v14 = v14.lanewise(VectorOperators.XOR, v2).lanewise(VectorOperators.ROR, 16);
      v10 = v10.add(v14);
      v6 = v6.lanewise(VectorOperators.XOR, v10).lanewise(VectorOperators.ROR, 12);
      v2 = v2.add(v6).add(IntVector.fromArray(SPECIES, m, SCHEDULE[s + 5]));
      v14 = v14.lanewise(VectorOperators.XOR, v2).lanewise(VectorOperators.ROR, 8);
      v10 = v10.add(v14);
      v6 = v6.lanewise(VectorOperators.XOR, v10).lanewise(VectorOperators.ROR, 7);

      v3 = v3.add(v7).add(IntVector.fromArray(SPECIES, m, SCHEDULE[s + 6]));
      v15 = v15.lanewise(VectorOperators.XOR, v3).lanewise(VectorOperators.ROR, 16);
      v11 = v11.add(v15);
      v7 = v7.lanewise(VectorOperators.XOR, v11).lanewise(VectorOperators.ROR, 12);
      v3 = v3.add(v7).add(IntVector.fromArray(SPECIES, m, SCHEDULE[s + 7]));
      v15 = v15.lanewise(VectorOperators.XOR, v3).lanewise(VectorOperators.ROR, 8);
      v11 = v11.add(v15);
      v7 = v7.lanewise(VectorOperators.XOR, v11).lanewise(VectorOperators.ROR, 7);

      // Diagonals.
      v0 = v0.add(v5).add(IntVector.fromArray(SPECIES, m, SCHEDULE[s + 8]));
      v15 = v15.lanewise(VectorOperators.XOR, v0).lanewise(VectorOperators.ROR, 16);
      v10 = v10.add(v15);
      v5 = v5.lanewise(VectorOperators.XOR, v10).lanewise(VectorOperators.ROR, 12);
      v0 = v0.add(v5).add(IntVector.fromArray(SPECIES, m, SCHEDULE[s + 9]));
      v15 = v15.lanewise(VectorOperators.XOR, v0).lanewise(VectorOperators.ROR, 8);
      v10 = v10.add(v15);
      v5 = v5.lanewise(VectorOperators.XOR, v10).lanewise(VectorOperators.ROR, 7);

      v1 = v1.add(v6).add(IntVector.fromArray(SPECIES, m, SCHEDULE[s + 10]));
      v12 = v12.lanewise(VectorOperators.XOR, v1).lanewise(VectorOperators.ROR, 16);
      v11 = v11.add(v12);
      v6 = v6.lanewise(VectorOperators.XOR, v11).lanewise(VectorOperators.ROR, 12);
      v1 = v1.add(v6).add(IntVector.fromArray(SPECIES, m, SCHEDULE[s + 11]));
      v12 = v12.lanewise(VectorOperators.XOR, v1).lanewise(VectorOperators.ROR, 8);
      v11 = v11.add(v12);
      v6 = v6.lanewise(VectorOperators.XOR, v11).lanewise(VectorOperators.ROR, 7);

      v2 = v2.add(v7).add(IntVector.fromArray(SPECIES, m, SCHEDULE[s + 12]));
      v13 = v13.lanewise(VectorOperators.XOR, v2).lanewise(VectorOperators.ROR, 16);
      v8 = v8.add(v13);
      v7 = v7.lanewise(VectorOperators.XOR, v8).lanewise(VectorOperators.ROR, 12);
      v2 = v2.add(v7).add(IntVector.fromArray(SPECIES, m, SCHEDULE[s + 13]));
      v13 = v13.lanewise(VectorOperators.XOR, v2).lanewise(VectorOperators.ROR, 8);
      v8 = v8.add(v13);
      v7 = v7.lanewise(VectorOperators.XOR, v8).lanewise(VectorOperators.ROR, 7);

      v3 = v3.add(v4).add(IntVector.fromArray(SPECIES, m, SCHEDULE[s + 14]));
      v14 = v14.lanewise(VectorOperators.XOR, v3).lanewise(VectorOperators.ROR, 16);
      v9 = v9.add(v14);
      v4 = v4.lanewise(VectorOperators.XOR, v9).lanewise(VectorOperators.ROR, 12);
      v3 = v3.add(v4).add(IntVector.fromArray(SPECIES, m, SCHEDULE[s + 15]));
      v14 = v14.lanewise(VectorOperators.XOR, v3).lanewise(VectorOperators.ROR, 8);
      v9 = v9.add(v14);
      v4 = v4.lanewise(VectorOperators.XOR, v9).lanewise(VectorOperators.ROR, 7);
    }

    v0.lanewise(VectorOperators.XOR, v8).intoArray(out, 0 * LANES);
    v1.lanewise(VectorOperators.XOR, v9).intoArray(out, 1 * LANES);
    v2.lanewise(VectorOperators.XOR, v10).intoArray(out, 2 * LANES);
    v3.lanewise(VectorOperators.XOR, v11).intoArray(out, 3 * LANES);
    v4.lanewise(VectorOperators.XOR, v12).intoArray(out, 4 * LANES);
    v5.lanewise(VectorOperators.XOR, v13).intoArray(out, 5 * LANES);
    v6.lanewise(VectorOperators.XOR, v14).intoArray(out, 6 * LANES);
    v7.lanewise(VectorOperators.XOR, v15).intoArray(out, 7 * LANES);
  }
}
