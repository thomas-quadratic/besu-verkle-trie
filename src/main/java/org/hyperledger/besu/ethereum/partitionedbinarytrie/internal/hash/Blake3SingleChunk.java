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
import java.util.Arrays;

import org.bouncycastle.crypto.Digest;

/**
 * BLAKE3 (32-byte output) for messages of at most one chunk ({@link #MAX_INPUT} bytes), in hash,
 * keyed-hash or key-derivation mode.
 *
 * <p>Every PBT hash input fits in one chunk, which is also the root: the message is split into
 * 64-byte blocks compressed in sequence, the first flagged {@code CHUNK_START}, the last {@code
 * CHUNK_END | ROOT}, with chunk counter 0. That skips the chunk tree and the allocations of a
 * general implementation. The mode only changes the starting chaining value (the IV, or a key) and
 * a flag set on every block.
 *
 * <p>The compression, {@link #compress}, works on local variables, which the JIT keeps in
 * registers, and is static so that {@link #keyedHash64} can hash one block without any state.
 * Longer inputs are rejected; {@link Blake3Hasher} sends them to Commons Codec.
 *
 * <p>Not thread-safe; {@link Blake3Hasher} keeps one instance per thread.
 */
final class Blake3SingleChunk implements Digest {

  static final int MAX_INPUT = 1024;

  static final int BLOCK_LEN = 64;
  static final int CHUNK_START = 1;
  static final int CHUNK_END = 2;
  static final int ROOT = 8;
  static final int KEYED_HASH = 16;
  static final int DERIVE_KEY_CONTEXT = 32;
  static final int DERIVE_KEY_MATERIAL = 64;

  private static final int IV0 = 0x6A09E667;
  private static final int IV1 = 0xBB67AE85;
  private static final int IV2 = 0x3C6EF372;
  private static final int IV3 = 0xA54FF53A;

  /** The IV as a little-endian chaining value, the starting state of hash mode. */
  static final byte[] IV_BYTES = new byte[32];

  /** Reads and writes 4 bytes at once, little-endian. */
  private static final VarHandle LE_INT =
      MethodHandles.byteArrayViewVarHandle(int[].class, ByteOrder.LITTLE_ENDIAN);

  static {
    final int[] iv = {IV0, IV1, IV2, IV3, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19};
    for (int i = 0; i < 8; i++) {
      LE_INT.set(IV_BYTES, 4 * i, iv[i]);
    }
  }

  /** Starting chaining value of the current mode: the IV, or a key. */
  private final byte[] start = new byte[32];

  /** Mode flag set on every block: 0, {@link #KEYED_HASH} or a key-derivation flag. */
  private int modeFlags;

  private final byte[] cv = new byte[32];
  private final byte[] block = new byte[BLOCK_LEN];
  private int blockLen;
  private int total;
  private boolean firstBlock;

  Blake3SingleChunk() {
    init(IV_BYTES, 0, 0);
  }

  /**
   * Switches mode, then resets: later hashes start from {@code key[keyOff, keyOff + 32)} with
   * {@code flags} set on every block, until the next call.
   *
   * @param key starting chaining value: {@link #IV_BYTES} for hash and context modes, the key for
   *     keyed and material modes
   * @param keyOff offset of the 32 key bytes
   * @param flags 0, {@link #KEYED_HASH}, {@link #DERIVE_KEY_CONTEXT} or {@link
   *     #DERIVE_KEY_MATERIAL}
   */
  void init(final byte[] key, final int keyOff, final int flags) {
    System.arraycopy(key, keyOff, start, 0, 32);
    modeFlags = flags;
    reset();
  }

  @Override
  public String getAlgorithmName() {
    return "BLAKE3-single-chunk";
  }

  @Override
  public int getDigestSize() {
    return 32;
  }

  /** Restarts the current mode. */
  @Override
  public void reset() {
    System.arraycopy(start, 0, cv, 0, 32);
    blockLen = 0;
    total = 0;
    firstBlock = true;
  }

  @Override
  public void update(final byte in) {
    reserve(1);
    if (blockLen == BLOCK_LEN) {
      compressFullBlock();
    }
    block[blockLen++] = in;
  }

  @Override
  public void update(final byte[] in, final int inOff, final int len) {
    reserve(len);
    int off = inOff;
    int remaining = len;
    while (remaining > 0) {
      // A full block is compressed only once more input arrives: the last block needs CHUNK_END.
      if (blockLen == BLOCK_LEN) {
        compressFullBlock();
      }
      final int n = Math.min(BLOCK_LEN - blockLen, remaining);
      System.arraycopy(in, off, block, blockLen, n);
      blockLen += n;
      off += n;
      remaining -= n;
    }
  }

  @Override
  public int doFinal(final byte[] out, final int outOff) {
    Arrays.fill(block, blockLen, BLOCK_LEN, (byte) 0);
    compress(
        cv,
        0,
        block,
        0,
        block,
        32,
        blockLen,
        modeFlags | (firstBlock ? CHUNK_START : 0) | CHUNK_END | ROOT,
        out,
        outOff);
    reset();
    return 32;
  }

  /**
   * Keyed BLAKE3 of the 64-byte message {@code lo[loOff, loOff + 32) || hi[hiOff, hiOff + 32)}: a
   * single compression, written to {@code out[outOff, outOff + 32)}.
   *
   * <p>A 64-byte message is one block that both starts and ends the only chunk, so the general
   * algorithm reduces to compressing it under the key with {@code CHUNK_START | CHUNK_END | ROOT |
   * KEYED_HASH}, counter 0 and block length 64. The halves are read in place.
   */
  static void keyedHash64(
      final byte[] key,
      final int keyOff,
      final byte[] lo,
      final int loOff,
      final byte[] hi,
      final int hiOff,
      final byte[] out,
      final int outOff) {
    compress(
        key,
        keyOff,
        lo,
        loOff,
        hi,
        hiOff,
        BLOCK_LEN,
        CHUNK_START | CHUNK_END | ROOT | KEYED_HASH,
        out,
        outOff);
  }

  private void reserve(final int len) {
    total += len;
    if (total > MAX_INPUT) {
      throw new IllegalStateException("input exceeds one BLAKE3 chunk (" + MAX_INPUT + " bytes)");
    }
  }

  private void compressFullBlock() {
    compress(
        cv, 0, block, 0, block, 32, BLOCK_LEN, modeFlags | (firstBlock ? CHUNK_START : 0), cv, 0);
    firstBlock = false;
    blockLen = 0;
  }

  /**
   * Compresses one block, chunk counter 0, and writes the first 8 output words, the new chaining
   * value, to {@code out[outOff, outOff + 32)}, which may overlap the input chaining value.
   *
   * @param cv input chaining value, 32 bytes at {@code cvOff}
   * @param lo first half of the block, message words 0 to 7, 32 bytes at {@code loOff}
   * @param hi second half of the block, message words 8 to 15, 32 bytes at {@code hiOff}
   * @param len number of message bytes in the block
   * @param flags block flags
   */
  static void compress(
      final byte[] cv,
      final int cvOff,
      final byte[] lo,
      final int loOff,
      final byte[] hi,
      final int hiOff,
      final int len,
      final int flags,
      final byte[] out,
      final int outOff) {
    int m0 = (int) LE_INT.get(lo, loOff);
    int m1 = (int) LE_INT.get(lo, loOff + 4);
    int m2 = (int) LE_INT.get(lo, loOff + 8);
    int m3 = (int) LE_INT.get(lo, loOff + 12);
    int m4 = (int) LE_INT.get(lo, loOff + 16);
    int m5 = (int) LE_INT.get(lo, loOff + 20);
    int m6 = (int) LE_INT.get(lo, loOff + 24);
    int m7 = (int) LE_INT.get(lo, loOff + 28);
    int m8 = (int) LE_INT.get(hi, hiOff);
    int m9 = (int) LE_INT.get(hi, hiOff + 4);
    int m10 = (int) LE_INT.get(hi, hiOff + 8);
    int m11 = (int) LE_INT.get(hi, hiOff + 12);
    int m12 = (int) LE_INT.get(hi, hiOff + 16);
    int m13 = (int) LE_INT.get(hi, hiOff + 20);
    int m14 = (int) LE_INT.get(hi, hiOff + 24);
    int m15 = (int) LE_INT.get(hi, hiOff + 28);

    int v0 = (int) LE_INT.get(cv, cvOff);
    int v1 = (int) LE_INT.get(cv, cvOff + 4);
    int v2 = (int) LE_INT.get(cv, cvOff + 8);
    int v3 = (int) LE_INT.get(cv, cvOff + 12);
    int v4 = (int) LE_INT.get(cv, cvOff + 16);
    int v5 = (int) LE_INT.get(cv, cvOff + 20);
    int v6 = (int) LE_INT.get(cv, cvOff + 24);
    int v7 = (int) LE_INT.get(cv, cvOff + 28);
    int v8 = IV0;
    int v9 = IV1;
    int v10 = IV2;
    int v11 = IV3;
    int v12 = 0; // chunk counter, low word
    int v13 = 0; // chunk counter, high word
    int v14 = len;
    int v15 = flags;

    for (int round = 0; round < 7; round++) {
      // Columns: g(0, 4, 8, 12), g(1, 5, 9, 13), g(2, 6, 10, 14), g(3, 7, 11, 15).
      v0 += v4 + m0;
      v12 = Integer.rotateRight(v12 ^ v0, 16);
      v8 += v12;
      v4 = Integer.rotateRight(v4 ^ v8, 12);
      v0 += v4 + m1;
      v12 = Integer.rotateRight(v12 ^ v0, 8);
      v8 += v12;
      v4 = Integer.rotateRight(v4 ^ v8, 7);

      v1 += v5 + m2;
      v13 = Integer.rotateRight(v13 ^ v1, 16);
      v9 += v13;
      v5 = Integer.rotateRight(v5 ^ v9, 12);
      v1 += v5 + m3;
      v13 = Integer.rotateRight(v13 ^ v1, 8);
      v9 += v13;
      v5 = Integer.rotateRight(v5 ^ v9, 7);

      v2 += v6 + m4;
      v14 = Integer.rotateRight(v14 ^ v2, 16);
      v10 += v14;
      v6 = Integer.rotateRight(v6 ^ v10, 12);
      v2 += v6 + m5;
      v14 = Integer.rotateRight(v14 ^ v2, 8);
      v10 += v14;
      v6 = Integer.rotateRight(v6 ^ v10, 7);

      v3 += v7 + m6;
      v15 = Integer.rotateRight(v15 ^ v3, 16);
      v11 += v15;
      v7 = Integer.rotateRight(v7 ^ v11, 12);
      v3 += v7 + m7;
      v15 = Integer.rotateRight(v15 ^ v3, 8);
      v11 += v15;
      v7 = Integer.rotateRight(v7 ^ v11, 7);

      // Diagonals: g(0, 5, 10, 15), g(1, 6, 11, 12), g(2, 7, 8, 13), g(3, 4, 9, 14).
      v0 += v5 + m8;
      v15 = Integer.rotateRight(v15 ^ v0, 16);
      v10 += v15;
      v5 = Integer.rotateRight(v5 ^ v10, 12);
      v0 += v5 + m9;
      v15 = Integer.rotateRight(v15 ^ v0, 8);
      v10 += v15;
      v5 = Integer.rotateRight(v5 ^ v10, 7);

      v1 += v6 + m10;
      v12 = Integer.rotateRight(v12 ^ v1, 16);
      v11 += v12;
      v6 = Integer.rotateRight(v6 ^ v11, 12);
      v1 += v6 + m11;
      v12 = Integer.rotateRight(v12 ^ v1, 8);
      v11 += v12;
      v6 = Integer.rotateRight(v6 ^ v11, 7);

      v2 += v7 + m12;
      v13 = Integer.rotateRight(v13 ^ v2, 16);
      v8 += v13;
      v7 = Integer.rotateRight(v7 ^ v8, 12);
      v2 += v7 + m13;
      v13 = Integer.rotateRight(v13 ^ v2, 8);
      v8 += v13;
      v7 = Integer.rotateRight(v7 ^ v8, 7);

      v3 += v4 + m14;
      v14 = Integer.rotateRight(v14 ^ v3, 16);
      v9 += v14;
      v4 = Integer.rotateRight(v4 ^ v9, 12);
      v3 += v4 + m15;
      v14 = Integer.rotateRight(v14 ^ v3, 8);
      v9 += v14;
      v4 = Integer.rotateRight(v4 ^ v9, 7);

      // Message permutation {2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8}: two cycles.
      final int t0 = m0;
      m0 = m2;
      m2 = m3;
      m3 = m10;
      m10 = m12;
      m12 = m9;
      m9 = m11;
      m11 = m5;
      m5 = t0;
      final int t1 = m1;
      m1 = m6;
      m6 = m4;
      m4 = m7;
      m7 = m13;
      m13 = m14;
      m14 = m15;
      m15 = m8;
      m8 = t1;
    }

    LE_INT.set(out, outOff, v0 ^ v8);
    LE_INT.set(out, outOff + 4, v1 ^ v9);
    LE_INT.set(out, outOff + 8, v2 ^ v10);
    LE_INT.set(out, outOff + 12, v3 ^ v11);
    LE_INT.set(out, outOff + 16, v4 ^ v12);
    LE_INT.set(out, outOff + 20, v5 ^ v13);
    LE_INT.set(out, outOff + 24, v6 ^ v14);
    LE_INT.set(out, outOff + 28, v7 ^ v15);
  }
}
