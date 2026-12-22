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

/**
 * Keccak-256 (Ethereum's Keccak, 0x01 padding, not SHA3-256) for messages of at most {@link
 * #MAX_INPUT} bytes.
 *
 * <p>The rate of Keccak-256 is 136 bytes and the padding takes at least one byte, so any message of
 * up to 135 bytes is absorbed as a single padded block: one keccak-f[1600] permutation, no
 * multi-block absorb and no streaming state. Every PBT node input fits (at most 133 bytes).
 *
 * <p>Same as {@link Keccak256SinglePermutation}, with the lane-complementing transform of the
 * Keccak team's reference code (XKCP, "Bebigokimisa"): lanes 1, 2, 8, 12, 17 and 20 are kept
 * complemented through the permutation, so that chi needs one NOT per plane instead of five. They
 * are complemented on the way in and, for the digest lanes 1 and 2, on the way out.
 */
public final class Keccak256LaneComplementing {

  /** Longest message absorbed in one block. */
  public static final int MAX_INPUT = 135;

  private static final int RATE = 136;

  /** Reads and writes 8 bytes at once, little-endian. */
  private static final VarHandle LE_LONG =
      MethodHandles.byteArrayViewVarHandle(long[].class, ByteOrder.LITTLE_ENDIAN);

  private static final ThreadLocal<byte[]> BLOCK = ThreadLocal.withInitial(() -> new byte[RATE]);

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

  private Keccak256LaneComplementing() {}

  /**
   * Keccak-256 of {@code in[off..off+len)}.
   *
   * @param in the message
   * @param off its offset
   * @param len its length, at most {@link #MAX_INPUT}
   * @param out receives the 32-byte digest
   * @param outOff offset in {@code out}
   */
  public static void hash(
      final byte[] in, final int off, final int len, final byte[] out, final int outOff) {
    checkLength(len);
    final byte[] block = BLOCK.get();
    System.arraycopy(in, off, block, 0, len);
    padAndPermute(block, len, out, outOff);
  }

  /**
   * {@code Keccak256(tag || a[aOff..aOff+aLen) || b[bOff..bOff+bLen))}.
   *
   * @return the 32-byte digest, in a new array
   */
  public static byte[] hash(
      final byte tag,
      final byte[] a,
      final int aOff,
      final int aLen,
      final byte[] b,
      final int bOff,
      final int bLen) {
    final int len = 1 + aLen + bLen;
    checkLength(len);
    final byte[] block = BLOCK.get();
    block[0] = tag;
    System.arraycopy(a, aOff, block, 1, aLen);
    System.arraycopy(b, bOff, block, 1 + aLen, bLen);
    final byte[] out = new byte[32];
    padAndPermute(block, len, out, 0);
    return out;
  }

  /**
   * {@code Keccak256(tag || a || b || c)} over the given slices.
   *
   * @return the 32-byte digest, in a new array
   */
  public static byte[] hash(
      final byte tag,
      final byte[] a,
      final int aOff,
      final int aLen,
      final byte[] b,
      final int bOff,
      final int bLen,
      final byte[] c,
      final int cOff,
      final int cLen) {
    final int len = 1 + aLen + bLen + cLen;
    checkLength(len);
    final byte[] block = BLOCK.get();
    block[0] = tag;
    System.arraycopy(a, aOff, block, 1, aLen);
    System.arraycopy(b, bOff, block, 1 + aLen, bLen);
    System.arraycopy(c, cOff, block, 1 + aLen + bLen, cLen);
    final byte[] out = new byte[32];
    padAndPermute(block, len, out, 0);
    return out;
  }

  private static void checkLength(final int len) {
    if (len < 0 || len > MAX_INPUT) {
      throw new IllegalArgumentException(
          "Keccak-256 single-permutation input must be at most " + MAX_INPUT + " bytes: " + len);
    }
  }

  /** Pads {@code block[0..len)} to one 136-byte block, permutes once and writes the digest. */
  private static void padAndPermute(
      final byte[] block, final int len, final byte[] out, final int outOff) {
    Arrays.fill(block, len, RATE, (byte) 0);
    block[len] = 0x01;
    block[RATE - 1] |= (byte) 0x80;
    permute(block, out, outOff);
  }

  /**
   * XORs the block into the zero state (lanes 0 to 16, the rest stay 0), complements lanes 1, 2, 8,
   * 12, 17 and 20, runs keccak-f[1600] and writes lanes 0 to 3, un-complemented.
   */
  private static void permute(final byte[] block, final byte[] out, final int outOff) {
    long a00 = (long) LE_LONG.get(block, 0);
    long a01 = ~(long) LE_LONG.get(block, 8);
    long a02 = ~(long) LE_LONG.get(block, 16);
    long a03 = (long) LE_LONG.get(block, 24);
    long a04 = (long) LE_LONG.get(block, 32);
    long a05 = (long) LE_LONG.get(block, 40);
    long a06 = (long) LE_LONG.get(block, 48);
    long a07 = (long) LE_LONG.get(block, 56);
    long a08 = ~(long) LE_LONG.get(block, 64);
    long a09 = (long) LE_LONG.get(block, 72);
    long a10 = (long) LE_LONG.get(block, 80);
    long a11 = (long) LE_LONG.get(block, 88);
    long a12 = ~(long) LE_LONG.get(block, 96);
    long a13 = (long) LE_LONG.get(block, 104);
    long a14 = (long) LE_LONG.get(block, 112);
    long a15 = (long) LE_LONG.get(block, 120);
    long a16 = (long) LE_LONG.get(block, 128);
    long a17 = -1L, a18 = 0, a19 = 0, a20 = -1L, a21 = 0, a22 = 0, a23 = 0, a24 = 0;
    for (int round = 0; round < 24; round++) {
      final long c0 = a00 ^ a05 ^ a10 ^ a15 ^ a20;
      final long c1 = a01 ^ a06 ^ a11 ^ a16 ^ a21;
      final long c2 = a02 ^ a07 ^ a12 ^ a17 ^ a22;
      final long c3 = a03 ^ a08 ^ a13 ^ a18 ^ a23;
      final long c4 = a04 ^ a09 ^ a14 ^ a19 ^ a24;
      final long d0 = c4 ^ Long.rotateLeft(c1, 1);
      final long d1 = c0 ^ Long.rotateLeft(c2, 1);
      final long d2 = c1 ^ Long.rotateLeft(c3, 1);
      final long d3 = c2 ^ Long.rotateLeft(c4, 1);
      final long d4 = c3 ^ Long.rotateLeft(c0, 1);
      final long b00 = a00 ^ d0;
      final long b01 = Long.rotateLeft((a06 ^ d1), 44);
      final long b02 = Long.rotateLeft((a12 ^ d2), 43);
      final long b03 = Long.rotateLeft((a18 ^ d3), 21);
      final long b04 = Long.rotateLeft((a24 ^ d4), 14);
      final long b05 = Long.rotateLeft((a03 ^ d3), 28);
      final long b06 = Long.rotateLeft((a09 ^ d4), 20);
      final long b07 = Long.rotateLeft((a10 ^ d0), 3);
      final long b08 = Long.rotateLeft((a16 ^ d1), 45);
      final long b09 = Long.rotateLeft((a22 ^ d2), 61);
      final long b10 = Long.rotateLeft((a01 ^ d1), 1);
      final long b11 = Long.rotateLeft((a07 ^ d2), 6);
      final long b12 = Long.rotateLeft((a13 ^ d3), 25);
      final long b13 = Long.rotateLeft((a19 ^ d4), 8);
      final long b14 = Long.rotateLeft((a20 ^ d0), 18);
      final long b15 = Long.rotateLeft((a04 ^ d4), 27);
      final long b16 = Long.rotateLeft((a05 ^ d0), 36);
      final long b17 = Long.rotateLeft((a11 ^ d1), 10);
      final long b18 = Long.rotateLeft((a17 ^ d2), 15);
      final long b19 = Long.rotateLeft((a23 ^ d3), 56);
      final long b20 = Long.rotateLeft((a02 ^ d2), 62);
      final long b21 = Long.rotateLeft((a08 ^ d3), 55);
      final long b22 = Long.rotateLeft((a14 ^ d4), 39);
      final long b23 = Long.rotateLeft((a15 ^ d0), 41);
      final long b24 = Long.rotateLeft((a21 ^ d1), 2);
      a00 = b00 ^ (b01 | b02);
      a01 = b01 ^ (~b02 | b03);
      a02 = b02 ^ (b03 & b04);
      a03 = b03 ^ (b04 | b00);
      a04 = b04 ^ (b00 & b01);
      a05 = b05 ^ (b06 | b07);
      a06 = b06 ^ (b07 & b08);
      a07 = b07 ^ (b08 | ~b09);
      a08 = b08 ^ (b09 | b05);
      a09 = b09 ^ (b05 & b06);
      a10 = b10 ^ (b11 | b12);
      a11 = b11 ^ (b12 & b13);
      a12 = b12 ^ (~b13 & b14);
      a13 = ~b13 ^ (b14 | b10);
      a14 = b14 ^ (b10 & b11);
      a15 = b15 ^ (b16 & b17);
      a16 = b16 ^ (b17 | b18);
      a17 = b17 ^ (~b18 | b19);
      a18 = ~b18 ^ (b19 & b15);
      a19 = b19 ^ (b15 | b16);
      a20 = b20 ^ (~b21 & b22);
      a21 = ~b21 ^ (b22 | b23);
      a22 = b22 ^ (b23 & b24);
      a23 = b23 ^ (b24 | b20);
      a24 = b24 ^ (b20 & b21);
      a00 ^= RC[round];
    }
    LE_LONG.set(out, outOff, a00);
    LE_LONG.set(out, outOff + 8, ~a01);
    LE_LONG.set(out, outOff + 16, ~a02);
    LE_LONG.set(out, outOff + 24, a03);
  }
}
