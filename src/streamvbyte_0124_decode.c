#include "streamvbyte.h"
#include "streamvbyte_isadetection.h"

#ifdef STREAMVBYTE_X64
#include "streamvbyte_shuffle_tables_0124_decode.h"
#endif

#include "streamvbyte_endian.h"
#include <string.h> // for memcpy

#ifdef __clang__
#pragma clang diagnostic ignored "-Wcast-align"
#pragma clang diagnostic ignored "-Wdeclaration-after-statement"
#endif

#ifdef STREAMVBYTE_X64
STREAMVBYTE_TARGET_SSE41
static inline __m128i svb_decode_sse41(uint32_t key,
                                  const uint8_t *__restrict__ *dataPtrPtr) {
  uint8_t len;
  __m128i Data = _mm_loadu_si128((const __m128i *)*dataPtrPtr);
  uint8_t *pshuf = (uint8_t *) &shuffleTable[key];
  __m128i Shuf = _mm_loadu_si128((const __m128i *)pshuf);
  len = lengthTable[key];
  Data = _mm_shuffle_epi8(Data, Shuf);
  *dataPtrPtr += len;
  return Data;
}
STREAMVBYTE_UNTARGET_REGION

STREAMVBYTE_TARGET_SSE41
static inline void svb_write_sse41(uint32_t *out, __m128i Vec) {
  _mm_storeu_si128((__m128i *)out, Vec);
}
STREAMVBYTE_UNTARGET_REGION

#endif // STREAMVBYTE_X64

static inline uint32_t svb_decode_data(const uint8_t **dataPtrPtr, uint8_t code) {
  const uint8_t *dataPtr = *dataPtrPtr;
  uint32_t val;

  if (code == 0) { // 0 byte
    val = 0;
  } else if (code == 1) { // 1 bytes
    val = (uint32_t)*dataPtr;
    dataPtr += 1;
  } else if (code == 2) { // 2 bytes
    val = svb_load_le(dataPtr, 2);
    dataPtr += 2;
  } else { // code == 3, 4 bytes
    val = svb_load_le(dataPtr, 4);
    dataPtr += 4;
  }

  *dataPtrPtr = dataPtr;
  return val;
}

static const uint8_t *svb_decode_scalar(uint32_t *outPtr, const uint8_t *keyPtr,
                                        const uint8_t *dataPtr,
                                        uint32_t count) {
  if (count == 0)
    return dataPtr; // no reads or writes if no data

  uint8_t shift = 0;
  uint32_t key = *keyPtr++;
  for (uint32_t c = 0; c < count; c++) {
    if (shift == 8) {
      shift = 0;
      key = *keyPtr++;
    }
    uint32_t val = svb_decode_data(&dataPtr, (key >> shift) & 0x3);
    *outPtr++ = val;
    shift += 2;
  }

  return dataPtr; // pointer to first unused byte after end
}

#ifdef STREAMVBYTE_X64
STREAMVBYTE_TARGET_SSE41
static const uint8_t *svb_decode_sse41_simple(uint32_t *out,
                                            const uint8_t *__restrict__ keyPtr,
                                     const uint8_t *__restrict__ dataPtr,
                                     uint64_t count) {

  uint64_t keybytes = count / 4; // number of key bytes
  __m128i Data;
  if (keybytes >= 8) {

    int64_t Offset = -(int64_t)keybytes / 8 + 1;

    // A byte pointer: converting keyPtr to a (possibly misaligned) uint64_t
    // pointer would be undefined behavior. The keys are read with memcpy.
    const uint8_t *keyPtr64 = keyPtr - 8 * Offset;
    uint64_t nextkeys;
    memcpy(&nextkeys, keyPtr64 + 8 * Offset, sizeof(nextkeys));
    for (; Offset != 0; ++Offset) {
      uint64_t keys = nextkeys;
      memcpy(&nextkeys, keyPtr64 + 8 * (Offset + 1), sizeof(nextkeys));

      Data = svb_decode_sse41((keys & 0xFF), &dataPtr);
      svb_write_sse41(out, Data);
      Data = svb_decode_sse41((keys & 0xFF00) >> 8, &dataPtr);
      svb_write_sse41(out + 4, Data);

      keys >>= 16;
      Data = svb_decode_sse41((keys & 0xFF), &dataPtr);
      svb_write_sse41(out + 8, Data);
      Data = svb_decode_sse41((keys & 0xFF00) >> 8, &dataPtr);
      svb_write_sse41(out + 12, Data);

      keys >>= 16;
      Data = svb_decode_sse41((keys & 0xFF), &dataPtr);
      svb_write_sse41(out + 16, Data);
      Data = svb_decode_sse41((keys & 0xFF00) >> 8, &dataPtr);
      svb_write_sse41(out + 20, Data);

      keys >>= 16;
      Data = svb_decode_sse41((keys & 0xFF), &dataPtr);
      svb_write_sse41(out + 24, Data);
      Data = svb_decode_sse41((keys & 0xFF00) >> 8, &dataPtr);
      svb_write_sse41(out + 28, Data);

      out += 32;
    }
    {
      uint64_t keys = nextkeys;

      Data = svb_decode_sse41((keys & 0xFF), &dataPtr);
      svb_write_sse41(out, Data);
      Data = svb_decode_sse41((keys & 0xFF00) >> 8, &dataPtr);
      svb_write_sse41(out + 4, Data);

      keys >>= 16;
      Data = svb_decode_sse41((keys & 0xFF), &dataPtr);
      svb_write_sse41(out + 8, Data);
      Data = svb_decode_sse41((keys & 0xFF00) >> 8, &dataPtr);
      svb_write_sse41(out + 12, Data);

      keys >>= 16;
      Data = svb_decode_sse41((keys & 0xFF), &dataPtr);
      svb_write_sse41(out + 16, Data);
      Data = svb_decode_sse41((keys & 0xFF00) >> 8, &dataPtr);
      svb_write_sse41(out + 20, Data);

      keys >>= 16;
      Data = svb_decode_sse41((keys & 0xFF), &dataPtr);
      svb_write_sse41(out + 24, Data);
      Data = svb_decode_sse41((keys & 0xFF00) >> 8, &dataPtr);
      svb_write_sse41(out + 28, Data);

      out += 32;
    }
  }

  return dataPtr;
}
STREAMVBYTE_UNTARGET_REGION

// Same as svb_decode_sse41_simple, but a block of 32 integers whose keys are
// all 0 (32 zeros, no data bytes) or all 3 (32 4-byte integers) takes a fast
// path. Only used by streamvbyte_decode_0124_branchy.
STREAMVBYTE_TARGET_SSE41
static const uint8_t *svb_decode_sse41_branchy(uint32_t *out,
                                               const uint8_t *__restrict__ keyPtr,
                                               const uint8_t *__restrict__ dataPtr,
                                               uint64_t count) {
  uint64_t keybytes = count / 4; // number of key bytes
  __m128i Data;
  for (; keybytes >= 8; keybytes -= 8, keyPtr += 8, out += 32) {
    uint64_t keys;
    memcpy(&keys, keyPtr, sizeof(keys));
    if (keys == 0) {
      const __m128i zero = _mm_setzero_si128();
      for (int i = 0; i < 8; i++)
        svb_write_sse41(out + 4 * i, zero);
      continue;
    }
    if (keys == ~UINT64_C(0)) {
      for (int i = 0; i < 8; i++)
        svb_write_sse41(out + 4 * i,
                        _mm_loadu_si128((const __m128i *)(dataPtr + 16 * i)));
      dataPtr += 128;
      continue;
    }
    for (int i = 0; i < 8; i++) {
      Data = svb_decode_sse41((uint32_t)(keys & 0xFF), &dataPtr);
      svb_write_sse41(out + 4 * i, Data);
      keys >>= 8;
    }
  }
  return dataPtr;
}
STREAMVBYTE_UNTARGET_REGION

#endif

// Scalar decoder with fast paths for blocks of 32 integers whose keys are all
// 0 (zeros) or all 3 (4-byte values). Byte-order independent.
static const uint8_t *svb_decode_scalar_branchy(uint32_t *out,
                                                const uint8_t *keyPtr,
                                                const uint8_t *dataPtr,
                                                uint32_t count) {
  for (; count >= 32; count -= 32, keyPtr += 8, out += 32) {
    uint64_t keys;
    memcpy(&keys, keyPtr, sizeof(keys));
    if (keys == 0) {
      memset(out, 0, 32 * sizeof(uint32_t));
    } else if (keys == ~UINT64_C(0)) {
      for (int i = 0; i < 32; i++)
        out[i] = svb_load_le(dataPtr + 4 * i, 4);
      dataPtr += 128;
    } else {
      dataPtr = svb_decode_scalar(out, keyPtr, dataPtr, 32);
    }
  }
  return svb_decode_scalar(out, keyPtr, dataPtr, count);
}

static inline size_t svb_decode_0124(const uint8_t *in, uint32_t *out,
                                     uint32_t count, bool branchy) {
  if (count == 0)
    return 0;

  const uint8_t *keyPtr = in;               // full list of keys is next
  uint32_t keyLen = ((count + 3) / 4);      // 2-bits per key (rounded up)
  const uint8_t *dataPtr = keyPtr + keyLen; // data starts at end of keys

#ifdef STREAMVBYTE_X64
  if(streamvbyte_sse41()) {
    dataPtr = branchy ? svb_decode_sse41_branchy(out, keyPtr, dataPtr, count)
                      : svb_decode_sse41_simple(out, keyPtr, dataPtr, count);
    out += count & ~ 31U;
    keyPtr += (count/4) & ~ 7U;
    count &= 31;
  }
#endif

  if (branchy)
    return (size_t)(svb_decode_scalar_branchy(out, keyPtr, dataPtr, count) - in);
  return (size_t)(svb_decode_scalar(out, keyPtr, dataPtr, count) - in);
}

// Read count 32-bit integers in maskedvbyte format from in, storing the result
// in out.  Returns the number of bytes read.
size_t streamvbyte_decode_0124(const uint8_t *in, uint32_t *out, uint32_t count) {
  return svb_decode_0124(in, out, count, false);
}

size_t streamvbyte_decode_0124_branchy(const uint8_t *in, uint32_t *out,
                                       uint32_t count) {
  return svb_decode_0124(in, out, count, true);
}

#if defined(STREAMVBYTE_IS_ARM64)
static uint64_t svb_validate_0124_vector(const uint8_t *keyPtr, uint32_t vecs) {
  static const uint8_t lut_vals[16] = {0, 1, 2, 4, 1, 2, 3, 5,
                                       2, 3, 4, 6, 4, 5, 6, 8};
  const uint8x16_t lut = vld1q_u8(lut_vals);
  const uint8x16_t nibble_mask = vdupq_n_u8(0x0F);
  uint64_t total = 0;

  uint32_t remaining = vecs;
  while (remaining > 0) {
    // Each nibble adds at most 8 per vector, so 31 * 8 = 248 <= 255.
    uint32_t chunk = remaining > 31U ? 31U : remaining;
    uint8x16_t acc_lo = vdupq_n_u8(0);
    uint8x16_t acc_hi = vdupq_n_u8(0);
    for (uint32_t i = 0; i < chunk; i++) {
      uint8x16_t k = vld1q_u8(keyPtr);
      acc_lo = vaddq_u8(acc_lo, vqtbl1q_u8(lut, vandq_u8(k, nibble_mask)));
      acc_hi = vaddq_u8(acc_hi, vqtbl1q_u8(lut, vshrq_n_u8(k, 4)));
      keyPtr += 16;
    }
    total += (uint64_t)vaddlvq_u8(acc_lo) + (uint64_t)vaddlvq_u8(acc_hi);
    remaining -= chunk;
  }

  return total;
}
#elif defined(STREAMVBYTE_X64)
STREAMVBYTE_TARGET_SSE41
static uint64_t svb_validate_0124_sse41(const uint8_t *keyPtr, uint32_t vecs) {
  const __m128i lut =
      _mm_setr_epi8(0, 1, 2, 4, 1, 2, 3, 5, 2, 3, 4, 6, 4, 5, 6, 8);
  const __m128i nibble_mask = _mm_set1_epi8(0x0F);
  const __m128i zero = _mm_setzero_si128();
  __m128i total = zero;

  uint32_t remaining = vecs;
  while (remaining > 0) {
    // Each nibble adds at most 8 per vector, so 31 * 8 = 248 <= 255.
    uint32_t chunk = remaining > 31U ? 31U : remaining;
    __m128i acc_lo = zero;
    __m128i acc_hi = zero;
    for (uint32_t i = 0; i < chunk; i++) {
      __m128i k = _mm_loadu_si128((const __m128i *)keyPtr);
      __m128i lo = _mm_and_si128(k, nibble_mask);
      __m128i hi = _mm_and_si128(_mm_srli_epi16(k, 4), nibble_mask);
      acc_lo = _mm_add_epi8(acc_lo, _mm_shuffle_epi8(lut, lo));
      acc_hi = _mm_add_epi8(acc_hi, _mm_shuffle_epi8(lut, hi));
      keyPtr += 16;
    }
    total = _mm_add_epi64(total, _mm_sad_epu8(acc_lo, zero));
    total = _mm_add_epi64(total, _mm_sad_epu8(acc_hi, zero));
    remaining -= chunk;
  }

  return (uint64_t)_mm_cvtsi128_si64(total) +
         (uint64_t)_mm_cvtsi128_si64(_mm_srli_si128(total, 8));
}
STREAMVBYTE_UNTARGET_REGION
#endif

bool streamvbyte_validate_stream_0124(const uint8_t *in, size_t inCount,
                                      uint32_t outCount) {
  if (inCount == 0 || outCount == 0)
    return inCount == outCount;

  // 2-bits per key (rounded up)
  // Note that we don't add to outCount in case it overflows
  uint32_t keyLen = outCount / 4;
  if (outCount & 3)
    keyLen++;

  // Check that there's enough space for the keys
  if (keyLen > inCount)
    return false;

  // Accumulate the key sizes in a wider type to avoid overflow
  const uint8_t *keyPtr = in;
  uint64_t encodedSize = 0;

#if defined(STREAMVBYTE_IS_ARM64)
  if (outCount >= 64) {
    uint32_t vecs = outCount / 64;
    encodedSize = svb_validate_0124_vector(keyPtr, vecs);
    keyPtr += (size_t)vecs * 16;
    outCount &= 63;
  }
#elif defined(STREAMVBYTE_X64)
  if (outCount >= 64 && streamvbyte_sse41()) {
    uint32_t vecs = outCount / 64;
    encodedSize = svb_validate_0124_sse41(keyPtr, vecs);
    keyPtr += (size_t)vecs * 16;
    outCount &= 63;
  }
#endif

  // Give the compiler a hint that it can avoid branches in the inner loop
  for (uint32_t c = 0; c < outCount / 4; c++) {
    uint32_t key = *keyPtr++;
    for (uint8_t shift = 0; shift < 8; shift += 2) {
      const uint8_t code = (key >> shift) & 0x3;
      encodedSize += (1 << code) >> 1;
    }
  }
  outCount &= 3;

  // Process the remainder (fewer than 4 values, so at most one key). Read the
  // key only if there is a remainder: otherwise in[keyLen] may be past the end.
  if (outCount) {
    const uint32_t key = *keyPtr;
    for (uint8_t shift = 0; shift < 2 * outCount; shift += 2) {
      const uint8_t code = (key >> shift) & 0x3;
      encodedSize += (1 << code) >> 1;
    }
  }

  return encodedSize == inCount - keyLen;
}
