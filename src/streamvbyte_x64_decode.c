#include "streamvbyte_isadetection.h"
#include "streamvbyte_shuffle_tables_decode.h"

#ifdef __clang__
#pragma clang diagnostic ignored "-Wcast-align"
#endif

#ifdef STREAMVBYTE_X64
STREAMVBYTE_TARGET_SSE41
static inline __m128i svb_decode_sse41(uint32_t key,
                                  const uint8_t *__restrict__ *dataPtrPtr) {
  uint8_t len;
  __m128i Data = _mm_loadu_si128((const __m128i *)*dataPtrPtr);
  uint8_t *pshuf = (uint8_t *) &shuffleTable[key];
  __m128i Shuf = _mm_loadu_si128((const __m128i *)pshuf);
#ifdef AVOIDLENGTHLOOKUP
  // this avoids the dependency on lengthTable,
  // see https://github.com/lemire/streamvbyte/issues/12
  len = pshuf[12 + (key >> 6)] + 1;
#else
  len = lengthTable[key];
#endif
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



STREAMVBYTE_TARGET_SSE41
static inline const uint8_t *svb_decode_sse41_simple(uint32_t *out,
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
    uint64_t keys;
    for (; Offset != 1; ++Offset) {
      memcpy(&keys, keyPtr64 + 8 * Offset, sizeof(keys));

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

// Expands 32 1-byte integers (8 key bytes equal to 0x00). Each group of four
// bytes is loaded separately so that compilers can use pmovzxbd from memory
// instead of extra shifts (GCC is much slower with 16-byte loads and shifts).
STREAMVBYTE_TARGET_SSE41
static inline void svb_decode_32x1_sse41(const uint8_t *dataPtr, uint32_t *out) {
  for (int i = 0; i < 8; i++) {
    uint32_t four;
    memcpy(&four, dataPtr + 4 * i, sizeof(four));
    svb_write_sse41(out + 4 * i, _mm_cvtepu8_epi32(_mm_cvtsi32_si128((int)four)));
  }
}
STREAMVBYTE_UNTARGET_REGION

// Copies 32 4-byte integers (8 key bytes equal to 0xFF).
STREAMVBYTE_TARGET_SSE41
static inline void svb_copy_32x4_sse41(const uint8_t *dataPtr, uint32_t *out) {
  for (int i = 0; i < 8; i++)
    svb_write_sse41(out + 4 * i,
                    _mm_loadu_si128((const __m128i *)(dataPtr + 16 * i)));
}
STREAMVBYTE_UNTARGET_REGION

// Same as svb_decode_sse41_simple, but blocks of 32 integers that are all
// 1-byte or all 4-byte take dedicated fast paths. Only used by the *_branchy
// functions: the extra branches mispredict when only some blocks qualify.
STREAMVBYTE_TARGET_SSE41
static inline const uint8_t *
svb_decode_sse41_branchy(uint32_t *out, const uint8_t *__restrict__ keyPtr,
                         const uint8_t *__restrict__ dataPtr, uint64_t count) {
  uint64_t keybytes = count / 4; // number of key bytes
  __m128i Data;
  for (; keybytes >= 8; keybytes -= 8, keyPtr += 8, out += 32) {
    uint64_t keys;
    memcpy(&keys, keyPtr, sizeof(keys));
    if (keys == 0) {
      svb_decode_32x1_sse41(dataPtr, out);
      dataPtr += 32;
      continue;
    }
    if (keys == ~UINT64_C(0)) {
      svb_copy_32x4_sse41(dataPtr, out);
      dataPtr += 128;
      continue;
    }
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
  }
  return dataPtr;
}
STREAMVBYTE_UNTARGET_REGION

STREAMVBYTE_TARGET_SSE41
static uint64_t svb_validate_sse41(const uint8_t *keyPtr, uint32_t vecs) {
  const __m128i lut =
      _mm_setr_epi8(0, 1, 2, 3, 1, 2, 3, 4, 2, 3, 4, 5, 3, 4, 5, 6);
  const __m128i nibble_mask = _mm_set1_epi8(0x0F);
  const __m128i zero = _mm_setzero_si128();
  __m128i total = zero;

  uint32_t remaining = vecs;
  while (remaining > 0) {
    // Each nibble adds at most 6 per vector, so 42 * 6 = 252 <= 255.
    uint32_t chunk = remaining > 42U ? 42U : remaining;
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
         (uint64_t)_mm_cvtsi128_si64(_mm_srli_si128(total, 8)) +
         (uint64_t)vecs * 64;
}
STREAMVBYTE_UNTARGET_REGION
#endif
