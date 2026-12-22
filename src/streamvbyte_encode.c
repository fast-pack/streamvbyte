#include "streamvbyte.h"
#include "streamvbyte_isadetection.h"

#include "streamvbyte_endian.h"
#include <string.h> // for memcpy

#ifdef __clang__
#pragma clang diagnostic ignored "-Wdeclaration-after-statement"
#endif

#ifdef STREAMVBYTE_X64
#include "streamvbyte_x64_encode.c"
#endif

static uint8_t svb_encode_data(uint32_t val, uint8_t *__restrict__ *dataPtrPtr) {
  uint8_t *dataPtr = *dataPtrPtr;
  uint8_t code;

  if (val < (1 << 8)) { // 1 byte
    *dataPtr = (uint8_t)(val);
    *dataPtrPtr += 1;
    code = 0;
  } else if (val < (1 << 16)) { // 2 bytes
    svb_store_le(dataPtr, val, 2);
    *dataPtrPtr += 2;
    code = 1;
  } else if (val < (1 << 24)) { // 3 bytes
    svb_store_le(dataPtr, val, 3);
    *dataPtrPtr += 3;
    code = 2;
  } else { // 4 bytes
    svb_store_le(dataPtr, val, sizeof(uint32_t));
    *dataPtrPtr += sizeof(uint32_t);
    code = 3;
  }

  return code;
}

static uint8_t *svb_encode_scalar(const uint32_t *in,
                                  uint8_t *__restrict__ keyPtr,
                                  uint8_t *__restrict__ dataPtr,
                                  uint32_t count) {
  if (count == 0)
    return dataPtr; // exit immediately if no data

  uint8_t shift = 0; // cycles 0, 2, 4, 6, 0, 2, 4, 6, ...
  uint8_t key = 0;
  for (uint32_t c = 0; c < count; c++) {
    if (shift == 8) {
      shift = 0;
      *keyPtr++ = key;
      key = 0;
    }
    uint32_t val = in[c];
    uint8_t code = svb_encode_data(val, &dataPtr);
    key |= code << shift;
    shift += 2;
  }

  *keyPtr = key;  // write last key (no increment needed)
  return dataPtr; // pointer to first unused data byte
}


#ifdef STREAMVBYTE_IS_ARM64
#include "streamvbyte_arm_encode.c"
#endif

static size_t svb_data_bytes_scalar(const uint32_t* in, uint32_t length) {
   size_t db = 0;
   for (uint32_t c = 0; c < length; c++) {
      uint32_t val = in[c];
      
      uint32_t bytes = 1 + (val > 0x000000FF) + (val > 0x0000FFFF) + (val > 0x00FFFFFF);
      db += bytes;
   }
   return db;
}

static size_t svb_data_bytes_0124_scalar(const uint32_t* in, uint32_t length) {
   size_t db = 0;
   for (uint32_t c = 0; c < length; c++) {
      uint32_t val = in[c];

      uint32_t bytes = (val > 0x00000000) + (val > 0x000000FF) + (val > 0x0000FFFF) * 2;
      db += bytes;
   }
   return db;
}

#ifdef STREAMVBYTE_IS_ARM64
// Data bytes of in[0..length-1] in the 1,2,3,4-byte format. Reads only those
// elements. Per element, bytes = 4 - (clz(v | 1) >> 3).
static size_t svb_data_bytes_neon(const uint32_t *in, uint32_t length) {
  const uint32x4_t ones = vdupq_n_u32(1U);
  uint32x4_t acc0 = vdupq_n_u32(0U);
  uint32x4_t acc1 = acc0;
  uint32x4_t acc2 = acc0;
  uint32x4_t acc3 = acc0;
  const uint32_t limit16 = length & ~15U;
  const uint32_t limit4 = length & ~3U;
  uint32_t i = 0;
  for (; i < limit16; i += 16U) {
    const uint32x4_t v0 = vld1q_u32(in + i);
    const uint32x4_t v1 = vld1q_u32(in + i + 4U);
    const uint32x4_t v2 = vld1q_u32(in + i + 8U);
    const uint32x4_t v3 = vld1q_u32(in + i + 12U);
    acc0 = vsraq_n_u32(acc0, vclzq_u32(vorrq_u32(v0, ones)), 3);
    acc1 = vsraq_n_u32(acc1, vclzq_u32(vorrq_u32(v1, ones)), 3);
    acc2 = vsraq_n_u32(acc2, vclzq_u32(vorrq_u32(v2, ones)), 3);
    acc3 = vsraq_n_u32(acc3, vclzq_u32(vorrq_u32(v3, ones)), 3);
  }
  for (; i < limit4; i += 4U) {
    const uint32x4_t v = vld1q_u32(in + i);
    acc0 = vsraq_n_u32(acc0, vclzq_u32(vorrq_u32(v, ones)), 3);
  }
  uint64x2_t wide = vpaddlq_u32(acc0);
  wide = vpadalq_u32(wide, acc1);
  wide = vpadalq_u32(wide, acc2);
  wide = vpadalq_u32(wide, acc3);
  const uint64_t saved = vaddvq_u64(wide);
  const uint32_t tail = length & 3U;
  return (size_t)limit4 * 4U - (size_t)saved +
         (tail ? svb_data_bytes_scalar(in + limit4, tail) : 0U);
}

// Same for the 0,1,2,4-byte format. Per element, bytes = 4 - saved, where
// saved = (v <= 0xFFFF) ? clz(v) >> 3 : 0 (clz(0) is 32 on NEON).
static size_t svb_data_bytes_0124_neon(const uint32_t *in, uint32_t length) {
  const uint32x4_t le_ffff = vdupq_n_u32(0xFFFFU);
  uint32x4_t acc0 = vdupq_n_u32(0U);
  uint32x4_t acc1 = acc0;
  uint32x4_t acc2 = acc0;
  uint32x4_t acc3 = acc0;
  const uint32_t limit16 = length & ~15U;
  const uint32_t limit4 = length & ~3U;
  uint32_t i = 0;
  for (; i < limit16; i += 16U) {
    const uint32x4_t v0 = vld1q_u32(in + i);
    const uint32x4_t v1 = vld1q_u32(in + i + 4U);
    const uint32x4_t v2 = vld1q_u32(in + i + 8U);
    const uint32x4_t v3 = vld1q_u32(in + i + 12U);
    acc0 = vsraq_n_u32(acc0, vandq_u32(vclzq_u32(v0), vcleq_u32(v0, le_ffff)), 3);
    acc1 = vsraq_n_u32(acc1, vandq_u32(vclzq_u32(v1), vcleq_u32(v1, le_ffff)), 3);
    acc2 = vsraq_n_u32(acc2, vandq_u32(vclzq_u32(v2), vcleq_u32(v2, le_ffff)), 3);
    acc3 = vsraq_n_u32(acc3, vandq_u32(vclzq_u32(v3), vcleq_u32(v3, le_ffff)), 3);
  }
  for (; i < limit4; i += 4U) {
    const uint32x4_t v = vld1q_u32(in + i);
    acc0 = vsraq_n_u32(acc0, vandq_u32(vclzq_u32(v), vcleq_u32(v, le_ffff)), 3);
  }
  uint64x2_t wide = vpaddlq_u32(acc0);
  wide = vpadalq_u32(wide, acc1);
  wide = vpadalq_u32(wide, acc2);
  wide = vpadalq_u32(wide, acc3);
  const uint64_t saved = vaddvq_u64(wide);
  const uint32_t tail = length & 3U;
  return (size_t)limit4 * 4U - (size_t)saved +
         (tail ? svb_data_bytes_0124_scalar(in + limit4, tail) : 0U);
}
#endif

size_t streamvbyte_compressedbytes(const uint32_t* in, uint32_t length) {
   if (length == 0)
      return 0;
   // number of control bytes:
   size_t cb = (length + 3) / 4;

#ifdef STREAMVBYTE_X64
   if (streamvbyte_sse41()) {
      return cb + svb_data_bytes_SSE41(in, length);
   }
#endif
#ifdef STREAMVBYTE_IS_ARM64
   return cb + svb_data_bytes_neon(in, length);
#else
   return cb + svb_data_bytes_scalar(in, length);
#endif
}

size_t streamvbyte_compressedbytes_0124(const uint32_t* in, uint32_t length) {
   if (length == 0)
      return 0;
   // number of control bytes:
   size_t cb = (length + 3) / 4;

#ifdef STREAMVBYTE_X64
   if (streamvbyte_sse41()) {
      return cb + svb_data_bytes_0124_SSE41(in, length);
   }
#endif
#ifdef STREAMVBYTE_IS_ARM64
   return cb + svb_data_bytes_0124_neon(in, length);
#else
   return cb + svb_data_bytes_0124_scalar(in, length);
#endif
}


// Encode an array of a given length read from in to out in streamvbyte format.
// Returns the number of bytes written.
size_t streamvbyte_encode(const uint32_t *in, uint32_t count, uint8_t *out) {
  if (count == 0)
    return 0;
#ifdef STREAMVBYTE_X64
  if(streamvbyte_sse41()) {
    return streamvbyte_encode_SSE41(in,count,out);
  }
#endif
  uint8_t *keyPtr = out;
  uint32_t keyLen = (count + 3) / 4;  // 2-bits rounded to full byte
  uint8_t *dataPtr = keyPtr + keyLen; // variable byte data after all keys

#if defined(STREAMVBYTE_IS_ARM64)

  uint32_t count_quads = count / 4;
  count -= 4 * count_quads;

  for (uint32_t c = 0; c < count_quads; c++) {
    dataPtr += streamvbyte_encode_quad(in, dataPtr, keyPtr);
    keyPtr++;
    in += 4;
  }

#endif

  return (size_t)(svb_encode_scalar(in, keyPtr, dataPtr, count) - out);
}
