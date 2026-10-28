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

/**
 * How a branch node is hashed. Leaves ({@code H(0x00 || key || value)}), the empty root (32 zero
 * bytes) and the tree shape are the same under every scheme.
 *
 * <p>Bits are numbered from 0, the most significant bit of the first key byte; {@code d} is the
 * absolute index of the bit a branch selects its child on. {@code enc(bits)} is the bit count as a
 * big-endian u16, then the bits MSB-first, zero-padded to a byte.
 *
 * <p>{@link #SPEC} is EIP-8297; the others are research variants, compared against it.
 */
public enum BranchHashScheme {

  /**
   * EIP-8297: {@code H(0x01 || enc(relative prefix) || L || R)}, the relative prefix being the bits
   * between the parent's selecting bit and {@code d}. Context-dependent: a branch that absorbs its
   * parent's prefix on a delete changes hash.
   */
  SPEC(false),

  /** {@code H(0x01 || u16be(d) || L || R)}: 67 bytes, 2 compressions. */
  SPLIT_BIT(true),

  /**
   * {@code BLAKE3_keyed(K[d], L || R)}: 64 bytes, 1 compression, with {@code K[d] =
   * BLAKE3_derive_key("EIP-8297 branch", u16be(d))}. The keyed-hash flag separates branches from
   * leaves, which stay unkeyed.
   */
  SPLIT_BIT_KEYED(true),

  /**
   * {@code H(0x01 || enc(bits [0, d)) || L || R)}: the absolute prefix, still allowing absence
   * proofs that stop early, at up to 133 bytes and 3 compressions for 66-byte keys.
   */
  ABSOLUTE_PREFIX(true);

  private final boolean contextFree;

  BranchHashScheme(final boolean contextFree) {
    this.contextFree = contextFree;
  }

  /**
   * Whether a branch hash depends only on the keys below it, not on where its parent splits. Then a
   * branch keeps its hash when its compressed prefix grows or shrinks, as on a sibling delete.
   *
   * @return {@code true} for every scheme but {@link #SPEC}
   */
  public boolean isContextFree() {
    return contextFree;
  }
}
