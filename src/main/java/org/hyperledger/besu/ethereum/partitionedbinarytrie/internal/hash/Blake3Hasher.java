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

import java.nio.charset.StandardCharsets;
import java.util.Arrays;

import org.apache.commons.codec.digest.Blake3;
import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;

/**
 * Thread-local BLAKE3 hashing (32-byte output) for trie keys and nodes.
 *
 * <p>Inputs of at most one chunk, which covers every PBT key and node, go to {@link
 * Blake3SingleChunk}; longer ones to Apache Commons Codec. The tagged overloads hash {@code tag}
 * followed by the given slices. Keyed hashing and key derivation serve the branch hash variants
 * studied next to EIP-8297. Not part of the public API.
 */
public final class Blake3Hasher {

  private static final ThreadLocal<Blake3SingleChunk> SINGLE_CHUNK =
      ThreadLocal.withInitial(Blake3SingleChunk::new);

  private static final ThreadLocal<Blake3> BLAKE3 = ThreadLocal.withInitial(Blake3::initHash);

  /** One-byte buffer for the domain tag (Commons Codec has no single-byte update). */
  private static final ThreadLocal<byte[]> TAG = ThreadLocal.withInitial(() -> new byte[1]);

  private Blake3Hasher() {}

  /** Hash {@code data} with BLAKE3, returning an owned 32-byte digest. */
  public static Bytes32 hashBytes(final Bytes data) {
    final byte[] bytes = data.toArrayUnsafe();
    return Bytes32.wrap(hashRaw(bytes, 0, bytes.length));
  }

  /** Hash {@code data[off, off + len)}, returning an owned 32-byte digest. */
  public static byte[] hashRaw(final byte[] data, final int off, final int len) {
    if (len <= Blake3SingleChunk.MAX_INPUT) {
      final Blake3SingleChunk digest = startSingleChunk();
      digest.update(data, off, len);
      return finish(digest);
    }
    final Blake3 blake3 = start();
    blake3.update(data, off, len);
    return finish(blake3);
  }

  /** Hash {@code tag || a || b}. */
  public static byte[] hash(
      final byte tag,
      final byte[] a,
      final int aOff,
      final int aLen,
      final byte[] b,
      final int bOff,
      final int bLen) {
    if (1 + aLen + bLen <= Blake3SingleChunk.MAX_INPUT) {
      final Blake3SingleChunk digest = startSingleChunk();
      digest.update(tag);
      digest.update(a, aOff, aLen);
      digest.update(b, bOff, bLen);
      return finish(digest);
    }
    final Blake3 blake3 = startTagged(tag);
    blake3.update(a, aOff, aLen);
    blake3.update(b, bOff, bLen);
    return finish(blake3);
  }

  /** Hash {@code tag || a || b || c}. */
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
    if (1 + aLen + bLen + cLen <= Blake3SingleChunk.MAX_INPUT) {
      final Blake3SingleChunk digest = startSingleChunk();
      digest.update(tag);
      digest.update(a, aOff, aLen);
      digest.update(b, bOff, bLen);
      digest.update(c, cOff, cLen);
      return finish(digest);
    }
    final Blake3 blake3 = startTagged(tag);
    blake3.update(a, aOff, aLen);
    blake3.update(b, bOff, bLen);
    blake3.update(c, cOff, cLen);
    return finish(blake3);
  }

  /** Keyed BLAKE3 of {@code data[off, off + len)} under the 32-byte {@code key[keyOff, +32)}. */
  public static byte[] keyedHash(
      final byte[] key, final int keyOff, final byte[] data, final int off, final int len) {
    if (len <= Blake3SingleChunk.MAX_INPUT) {
      final Blake3SingleChunk digest = startSingleChunk(key, keyOff, Blake3SingleChunk.KEYED_HASH);
      digest.update(data, off, len);
      return finish(digest);
    }
    final Blake3 blake3 = Blake3.initKeyedHash(Arrays.copyOfRange(key, keyOff, keyOff + 32));
    blake3.update(data, off, len);
    return finish(blake3);
  }

  /**
   * Keyed BLAKE3 of {@code a || b}, two 32-byte slices, through the general single-chunk path.
   * {@link #keyedHash64} computes the same with one compression and no copy.
   */
  public static byte[] keyedHash(
      final byte[] key,
      final int keyOff,
      final byte[] a,
      final int aOff,
      final byte[] b,
      final int bOff) {
    final Blake3SingleChunk digest = startSingleChunk(key, keyOff, Blake3SingleChunk.KEYED_HASH);
    digest.update(a, aOff, 32);
    digest.update(b, bOff, 32);
    return finish(digest);
  }

  /**
   * Keyed BLAKE3 of {@code lo[loOff, +32) || hi[hiOff, +32)} under {@code key[keyOff, +32)},
   * written to {@code out[outOff, +32)}: one compression, nothing allocated.
   */
  public static void keyedHash64(
      final byte[] key,
      final int keyOff,
      final byte[] lo,
      final int loOff,
      final byte[] hi,
      final int hiOff,
      final byte[] out,
      final int outOff) {
    Blake3SingleChunk.keyedHash64(key, keyOff, lo, loOff, hi, hiOff, out, outOff);
  }

  /**
   * BLAKE3 {@code derive_key}: the 32-byte key derived from {@code material[off, off + len)} in
   * {@code context}.
   *
   * <p>The context string is hashed under the IV with {@code DERIVE_KEY_CONTEXT}; its hash is the
   * key under which the material is hashed with {@code DERIVE_KEY_MATERIAL}.
   */
  public static byte[] deriveKey(
      final String context, final byte[] material, final int off, final int len) {
    final byte[] contextBytes = context.getBytes(StandardCharsets.UTF_8);
    if (contextBytes.length > Blake3SingleChunk.MAX_INPUT || len > Blake3SingleChunk.MAX_INPUT) {
      final Blake3 blake3 = Blake3.initKeyDerivationFunction(contextBytes);
      blake3.update(material, off, len);
      return finish(blake3);
    }
    Blake3SingleChunk digest =
        startSingleChunk(Blake3SingleChunk.IV_BYTES, 0, Blake3SingleChunk.DERIVE_KEY_CONTEXT);
    digest.update(contextBytes, 0, contextBytes.length);
    final byte[] contextKey = finish(digest);
    digest = startSingleChunk(contextKey, 0, Blake3SingleChunk.DERIVE_KEY_MATERIAL);
    digest.update(material, off, len);
    return finish(digest);
  }

  /** Hash mode; reset first: a hash that threw midway must not leak into the next one. */
  private static Blake3SingleChunk startSingleChunk() {
    return startSingleChunk(Blake3SingleChunk.IV_BYTES, 0, 0);
  }

  private static Blake3SingleChunk startSingleChunk(
      final byte[] key, final int keyOff, final int flags) {
    final Blake3SingleChunk digest = SINGLE_CHUNK.get();
    digest.init(key, keyOff, flags);
    return digest;
  }

  private static byte[] finish(final Blake3SingleChunk digest) {
    final byte[] out = new byte[32];
    digest.doFinal(out, 0);
    return out;
  }

  private static Blake3 start() {
    return BLAKE3.get().reset();
  }

  private static Blake3 startTagged(final byte tag) {
    final byte[] tagBuffer = TAG.get();
    tagBuffer[0] = tag;
    return start().update(tagBuffer);
  }

  private static byte[] finish(final Blake3 blake3) {
    final byte[] out = new byte[32];
    blake3.doFinalize(out);
    return out;
  }
}
