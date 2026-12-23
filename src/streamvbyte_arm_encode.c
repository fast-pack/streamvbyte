#include "streamvbyte_isadetection.h"
#include "streamvbyte_shuffle_tables_encode.h"
#ifdef STREAMVBYTE_ARM
static const uint8_t pgatherlo[] = {12, 8, 4, 0, 12, 8, 4, 0}; // apparently only used in streamvbyte_encode4
#define concat (1 | 1 << 10 | 1 << 20 | 1 << 30)
#define sum (1 | 1 << 8 | 1 << 16 | 1 << 24)
static const  uint32_t pAggregators[2] = {concat, sum}; // apparently only used in streamvbyte_encode4

static inline size_t streamvbyte_encode4(uint32x4_t data, uint8_t *__restrict__ outData, uint8_t *__restrict__ outCode) {

  const uint8x8_t gatherlo = vld1_u8(pgatherlo);
  const uint32x2_t Aggregators = vld1_u32(pAggregators);

  // lane code is 3 - (saturating sub) (clz(data)/8)
  uint32x4_t clzbytes = vshrq_n_u32(vclzq_u32(data), 3);
  uint32x4_t lanecodes = vqsubq_u32(vdupq_n_u32(3), clzbytes);

  // nops
  uint8x16_t lanebytes = vreinterpretq_u8_u32(lanecodes);
#ifdef STREAMVBYTE_IS_ARM64
  uint8x8_t lobytes = vqtbl1_u8( lanebytes, gatherlo );
#else
  uint8x8x2_t twohalves = {{vget_low_u8(lanebytes), vget_high_u8(lanebytes)}};

  // shuffle lsbytes into two copies of an int
  uint8x8_t lobytes = vtbl2_u8(twohalves, gatherlo);
#endif

  uint32x2_t mulshift = vreinterpret_u32_u8(lobytes);

  // Lane 0 holds the key in its top byte, lane 1 the data length minus 4:
  // move both to a general-purpose register at once.
  uint64_t codeAndLength =
      vget_lane_u64(vreinterpret_u64_u32(vmul_u32(mulshift, Aggregators)), 0);
  uint8_t code = (uint8_t)(codeAndLength >> 24);
  size_t length = 4 + (size_t)(codeAndLength >> 56);

  // shuffle in 8-byte chunks
  uint8x16_t databytes = vreinterpretq_u8_u32(data);
  uint8x16_t encodingShuffle = vld1q_u8(&shuf_lut[(code & 0x3F) * 16]);
#ifdef STREAMVBYTE_IS_ARM64
  vst1q_u8(outData, vqtbl1q_u8(databytes, encodingShuffle));
#else
  uint8x8x2_t datahalves = {{vget_low_u8(databytes), vget_high_u8(databytes)}};
  vst1_u8(outData, vtbl2_u8(datahalves, vget_low_u8(encodingShuffle)));
  vst1_u8(outData + 8, vtbl2_u8(datahalves, vget_high_u8(encodingShuffle)));
#endif

  *outCode = code;
  return length;
}

static inline size_t streamvbyte_encode_quad(const uint32_t *__restrict__ in, uint8_t *__restrict__ outData, uint8_t *__restrict__ outCode) {
  uint32x4_t inq = vld1q_u32(in);

  return streamvbyte_encode4(inq, outData, outCode);
}

#ifdef STREAMVBYTE_IS_ARM64
static inline size_t streamvbyte_encode8(uint32x4_t d0, uint32x4_t d1,
                                         uint8_t *__restrict__ outData,
                                         uint8_t *__restrict__ outKeys) {
  // Packs four 2-bit lane codes in little-endian bytes [c0, c1, c2, c3] into
  // bits 24..31: lower cross-terms occupy disjoint 2-bit slots (6, 12, 14, 18,
  // 20, 22) with zero carry into bit 24; upper cross-terms wrap past bit 31.
  const uint32_t concat_fwd = (1U << 6) | (1U << 12) | (1U << 18) | (1U << 24);

  uint32x4_t c0 = vclzq_u32(d0);
  uint32x4_t c1 = vclzq_u32(d1);
  uint16x8_t u16 =
      vuzp1q_u16(vreinterpretq_u16_u32(c0), vreinterpretq_u16_u32(c1));
  uint8x8_t lanecodes = vqsub_u8(vdup_n_u8(3), vshrn_n_u16(u16, 3));
  uint64_t lc64 = vget_lane_u64(vreinterpret_u64_u8(lanecodes), 0);

  uint32_t code0 = ((uint32_t)lc64 * concat_fwd) >> 24;
  uint32_t code1 = ((uint32_t)(lc64 >> 32) * concat_fwd) >> 24;

  uint16_t keys16 = (uint16_t)(code0 | (code1 << 8));
  memcpy(outKeys, &keys16, sizeof(keys16));

  uint8x16_t shuf0 = vld1q_u8(&shuf_lut[(code0 & 0x3FU) * 16U]);
  uint8x16_t shuf1 = vld1q_u8(&shuf_lut[(code1 & 0x3FU) * 16U]);
  size_t len0 = len_lut[code0];
  size_t len1 = len_lut[code1];

  vst1q_u8(outData, vqtbl1q_u8(vreinterpretq_u8_u32(d0), shuf0));
  vst1q_u8(outData + len0, vqtbl1q_u8(vreinterpretq_u8_u32(d1), shuf1));
  return len0 + len1;
}
#endif
#endif
