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
package org.hyperledger.besu.ethereum.partitionedbinarytrie.trie.node;

import org.hyperledger.besu.ethereum.partitionedbinarytrie.internal.bytes.ByteTrieOps;
import org.hyperledger.besu.ethereum.partitionedbinarytrie.internal.hash.Blake3Hasher;
import org.hyperledger.besu.ethereum.partitionedbinarytrie.keys.TrieConstants;
import org.hyperledger.besu.ethereum.partitionedbinarytrie.trie.BranchHashScheme;

/**
 * Hashes nodes under one {@link BranchHashScheme} and counts the work: one per trie.
 *
 * <p>Counts are plain fields, exact while one thread hashes; a parallel trie may lose increments.
 */
public final class NodeHasher {

  /** Context of the branch keys of {@link BranchHashScheme#SPLIT_BIT_KEYED}. */
  public static final String BRANCH_KEY_CONTEXT = "EIP-8297 branch";

  /** Number of branch keys, one per split bit of a key of at most 66 bytes and a bit to spare. */
  public static final int BRANCH_KEY_COUNT = 529;

  /** SPEC hasher behind {@link TrieNode#merkleHashBytes()}. */
  static final NodeHasher DEFAULT = new NodeHasher(BranchHashScheme.SPEC);

  /** Buffer for the encoded prefix or split bit: a u16 then up to a whole key. */
  private static final ThreadLocal<byte[]> ENCODING =
      ThreadLocal.withInitial(() -> new byte[2 + TrieConstants.MAX_KEY_LENGTH]);

  private final BranchHashScheme scheme;
  private long leafHashes;
  private long branchHashes;
  private long reusedBranchHashes;
  private long compressions;

  public NodeHasher(final BranchHashScheme scheme) {
    this.scheme = scheme;
  }

  public BranchHashScheme scheme() {
    return scheme;
  }

  /**
   * A buffer for the absolute path of the node being hashed, when the scheme needs it.
   *
   * @return a buffer for every bit of the longest key, or {@code null} if the scheme ignores paths
   */
  public byte[] newPath() {
    return scheme == BranchHashScheme.ABSOLUTE_PREFIX
        ? new byte[TrieConstants.MAX_KEY_LENGTH + 1]
        : null;
  }

  /**
   * {@link #newPath()} holding the first bits of {@code key}: the path of a node below which every
   * key starts like {@code key}.
   *
   * @param key a key below the node
   * @param keyLen its length in bytes
   * @return the buffer, or {@code null} if the scheme ignores paths
   */
  public byte[] newPath(final byte[] key, final int keyLen) {
    final byte[] path = newPath();
    if (path != null) {
      System.arraycopy(key, 0, path, 0, keyLen);
    }
    return path;
  }

  /** {@code H(0x00 || key || value)}, the same under every scheme. */
  byte[] leafHash(final byte[] key, final int keyLen, final byte[] value) {
    leafHashes++;
    compressions += blocks(1 + keyLen + TrieConstants.VALUE_LENGTH);
    return ByteTrieOps.leafHash(key, keyLen, value);
  }

  /**
   * Hash of a branch under {@link #scheme()}.
   *
   * @param prefix relative prefix, packed
   * @param prefixLen its length in bits
   * @param path absolute path bits, valid up to {@code split}, for {@link
   *     BranchHashScheme#ABSOLUTE_PREFIX}
   * @param split {@code d}, the absolute index of the selecting bit
   * @param left left child hash
   * @param right right child hash
   * @return the 32-byte hash
   */
  byte[] branchHash(
      final byte[] prefix,
      final int prefixLen,
      final byte[] path,
      final int split,
      final byte[] left,
      final byte[] right) {
    branchHashes++;
    switch (scheme) {
      case SPEC -> {
        compressions += blocks(3 + ((prefixLen + 7) >>> 3) + 64);
        return ByteTrieOps.branchHash(prefix, prefixLen, left, right);
      }
      case SPLIT_BIT -> {
        compressions += blocks(3 + 64);
        final byte[] encoding = ENCODING.get();
        encoding[0] = (byte) (split >>> 8);
        encoding[1] = (byte) split;
        return tagged(encoding, 2, left, right);
      }
      case SPLIT_BIT_KEYED -> {
        compressions++;
        final byte[] out = new byte[32];
        Blake3Hasher.keyedHash64(
            BranchKeys.TABLE, BranchKeys.offset(split), left, 0, right, 0, out, 0);
        return out;
      }
      case ABSOLUTE_PREFIX -> {
        final byte[] encoding = ENCODING.get();
        final int encodingLen = ByteTrieOps.encodeBitPrefix(path, split, encoding, 0);
        compressions += blocks(1 + encodingLen + 64);
        return tagged(encoding, encodingLen, left, right);
      }
    }
    throw new IllegalStateException("Unknown scheme " + scheme);
  }

  /** Records a branch hash taken over from the node a branch replaced, instead of computed. */
  void reusedBranchHash() {
    reusedBranchHashes++;
  }

  public HashCounts counts() {
    return new HashCounts(leafHashes, branchHashes, reusedBranchHashes, compressions);
  }

  public void resetCounts() {
    leafHashes = 0;
    branchHashes = 0;
    reusedBranchHashes = 0;
    compressions = 0;
  }

  /**
   * Hashing work since the last reset.
   *
   * @param leafHashes leaf hashes computed
   * @param branchHashes branch hashes computed
   * @param reusedBranchHashes branch hashes kept from a replaced node instead of computed
   * @param compressions BLAKE3 compressions of the computed hashes
   */
  public record HashCounts(
      long leafHashes, long branchHashes, long reusedBranchHashes, long compressions) {

    public HashCounts minus(final HashCounts other) {
      return new HashCounts(
          leafHashes - other.leafHashes,
          branchHashes - other.branchHashes,
          reusedBranchHashes - other.reusedBranchHashes,
          compressions - other.compressions);
    }
  }

  private static byte[] tagged(
      final byte[] encoding, final int encodingLen, final byte[] left, final byte[] right) {
    return Blake3Hasher.hash(
        TrieConstants.BRANCH_NODE_TAG, encoding, 0, encodingLen, left, 0, 32, right, 0, 32);
  }

  /** BLAKE3 compressions for a single-chunk input of {@code len} bytes. */
  private static int blocks(final int len) {
    return len == 0 ? 1 : (len + 63) >>> 6;
  }

  /** The branch keys {@code K[d]}, derived on first use. */
  public static final class BranchKeys {

    /** {@code K[d]} at offset {@code 32 * d}. */
    public static final byte[] TABLE = derive();

    private BranchKeys() {}

    /**
     * Offset of {@code K[split]} in {@link #TABLE}.
     *
     * @param split the split bit {@code d}
     * @return {@code 32 * split}
     * @throws IllegalArgumentException past the last key, for keys longer than 66 bytes
     */
    public static int offset(final int split) {
      if (split >= BRANCH_KEY_COUNT) {
        throw new IllegalArgumentException(
            "No branch key for split bit " + split + ": keys longer than 66 bytes");
      }
      return 32 * split;
    }

    /** {@code BLAKE3_derive_key(BRANCH_KEY_CONTEXT, u16be(d))}. */
    public static byte[] deriveKey(final int split) {
      return Blake3Hasher.deriveKey(
          BRANCH_KEY_CONTEXT, new byte[] {(byte) (split >>> 8), (byte) split}, 0, 2);
    }

    private static byte[] derive() {
      final byte[] table = new byte[32 * BRANCH_KEY_COUNT];
      for (int d = 0; d < BRANCH_KEY_COUNT; d++) {
        System.arraycopy(deriveKey(d), 0, table, 32 * d, 32);
      }
      return table;
    }
  }
}
