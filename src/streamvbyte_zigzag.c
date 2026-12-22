#include "streamvbyte_zigzag.h"

#if (defined(__x86_64__) || defined(_M_AMD64)) && !defined(_M_ARM64EC)
#define STREAMVBYTE_ZIGZAG_X64 1
#include <emmintrin.h>
#elif (defined(__aarch64__) || defined(_M_ARM64) || defined(_M_ARM64EC)) &&    \
    !defined(__AARCH64EB__) &&                                                 \
    (!defined(__BYTE_ORDER__) || (__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__))
#define STREAMVBYTE_ZIGZAG_ARM64 1
#if defined(_MSC_VER) && !defined(__clang__)
#include <arm64_neon.h>
#else
#include <arm_neon.h>
#endif
#endif

static inline uint32_t svb_zigzag_encode_32(uint32_t val) {
  return (val << 1) ^ (0U - (val >> 31));
}

static inline int32_t svb_zigzag_decode_32(uint32_t val) {
  return (int32_t)((val >> 1) ^ (0U - (val & 1U)));
}

#if defined(STREAMVBYTE_ZIGZAG_X64)
static inline __m128i svb_zigzag_decode_sse2(__m128i v) {
  __m128i sign = _mm_srai_epi32(_mm_slli_epi32(v, 31), 31);
  return _mm_xor_si128(_mm_srli_epi32(v, 1), sign);
}

static inline __m128i svb_local_prefix_sum_sse2(__m128i d) {
  d = _mm_add_epi32(d, _mm_slli_si128(d, 4));
  return _mm_add_epi32(d, _mm_slli_si128(d, 8));
}
#elif defined(STREAMVBYTE_ZIGZAG_ARM64)
static inline int32x4_t svb_zigzag_decode_neon(uint32x4_t v) {
  int32x4_t s = vreinterpretq_s32_u32(v);
  int32x4_t sign = vshrq_n_s32(vshlq_n_s32(s, 31), 31);
  return veorq_s32(vreinterpretq_s32_u32(vshrq_n_u32(v, 1)), sign);
}

static inline uint32x4_t svb_local_prefix_sum_neon(uint32x4_t d,
                                                   uint32x4_t zero) {
  d = vaddq_u32(d, vextq_u32(zero, d, 3));
  return vaddq_u32(d, vextq_u32(zero, d, 2));
}
#endif

void zigzag_encode(const int32_t *in, uint32_t *out, size_t N) {
  if (N == 0) {
    return;
  }
  for (size_t i = 0; i < N; i++) {
    out[i] = svb_zigzag_encode_32((uint32_t)in[i]);
  }
}

void zigzag_delta_encode(const int32_t *in, uint32_t *out, size_t N,
                         int32_t prev) {
  if (N == 0) {
    return;
  }
  for (size_t i = 0; i < N; i++) {
    // Capture in[i] before writing out[i] so in == out (in-place) is safe.
    // Subtract as uint32_t: the difference of two int32_t values may
    // overflow int32_t (undefined behavior), but wraps around as intended.
    int32_t cur = in[i];
    out[i] = svb_zigzag_encode_32((uint32_t)cur - (uint32_t)prev);
    prev = cur;
  }
}

void zigzag_decode(const uint32_t *in, int32_t *out, size_t N) {
  if (N == 0) {
    return;
  }
  for (size_t i = 0; i < N; i++) {
    out[i] = svb_zigzag_decode_32(in[i]);
  }
}

void zigzag_delta_decode(const uint32_t *in, int32_t *out, size_t N,
                         int32_t prev) {
  if (N == 0) {
    return;
  }
  size_t i = 0;
  // Accumulate as uint32_t: the sum may overflow int32_t (undefined
  // behavior), but wraps around as intended.
  uint32_t acc = (uint32_t)prev;
#if defined(STREAMVBYTE_ZIGZAG_X64)
  __m128i prev_vec = _mm_set1_epi32(prev);
  for (; i + 8 <= N; i += 8) {
    __m128i v0 = _mm_loadu_si128((const __m128i *)(const void *)(in + i));
    __m128i v1 = _mm_loadu_si128((const __m128i *)(const void *)(in + i + 4));
    __m128i d0 = svb_local_prefix_sum_sse2(svb_zigzag_decode_sse2(v0));
    __m128i d1 = svb_local_prefix_sum_sse2(svb_zigzag_decode_sse2(v1));
    // Combine the two quads off the loop-carried chain so prev_vec is
    // broadcast and added only once per 8 integers.
    __m128i d1_rel = _mm_add_epi32(d1, _mm_shuffle_epi32(d0, 0xFF));
    __m128i carry = _mm_shuffle_epi32(prev_vec, 0xFF);
    __m128i r0 = _mm_add_epi32(d0, carry);
    __m128i r1 = _mm_add_epi32(d1_rel, carry);
    prev_vec = r1;
    _mm_storeu_si128((__m128i *)(void *)(out + i), r0);
    _mm_storeu_si128((__m128i *)(void *)(out + i + 4), r1);
  }
  if (i + 4 <= N) {
    __m128i v0 = _mm_loadu_si128((const __m128i *)(const void *)(in + i));
    __m128i d0 = svb_local_prefix_sum_sse2(svb_zigzag_decode_sse2(v0));
    __m128i r0 = _mm_add_epi32(d0, _mm_shuffle_epi32(prev_vec, 0xFF));
    prev_vec = r0;
    _mm_storeu_si128((__m128i *)(void *)(out + i), r0);
    i += 4;
  }
  acc = (uint32_t)_mm_cvtsi128_si32(_mm_srli_si128(prev_vec, 12));
#elif defined(STREAMVBYTE_ZIGZAG_ARM64)
  uint32x4_t prev_vec = vdupq_n_u32(acc);
  const uint32x4_t zero = vdupq_n_u32(0);
  for (; i + 8 <= N; i += 8) {
    uint32x4_t v0 = vld1q_u32(in + i);
    uint32x4_t v1 = vld1q_u32(in + i + 4);
    uint32x4_t d0 = svb_local_prefix_sum_neon(
        vreinterpretq_u32_s32(svb_zigzag_decode_neon(v0)), zero);
    uint32x4_t d1 = svb_local_prefix_sum_neon(
        vreinterpretq_u32_s32(svb_zigzag_decode_neon(v1)), zero);
    // Combine the two quads off the loop-carried chain so prev_vec is
    // broadcast and added only once per 8 integers.
    uint32x4_t d1_rel = vaddq_u32(d1, vdupq_laneq_u32(d0, 3));
    uint32x4_t carry = vdupq_laneq_u32(prev_vec, 3);
    uint32x4_t r0 = vaddq_u32(d0, carry);
    uint32x4_t r1 = vaddq_u32(d1_rel, carry);
    prev_vec = r1;
    vst1q_s32(out + i, vreinterpretq_s32_u32(r0));
    vst1q_s32(out + i + 4, vreinterpretq_s32_u32(r1));
  }
  if (i + 4 <= N) {
    uint32x4_t v0 = vld1q_u32(in + i);
    uint32x4_t d0 = svb_local_prefix_sum_neon(
        vreinterpretq_u32_s32(svb_zigzag_decode_neon(v0)), zero);
    uint32x4_t r0 = vaddq_u32(d0, vdupq_laneq_u32(prev_vec, 3));
    prev_vec = r0;
    vst1q_s32(out + i, vreinterpretq_s32_u32(r0));
    i += 4;
  }
  acc = vgetq_lane_u32(prev_vec, 3);
#endif
  for (; i < N; i++) {
    acc += (uint32_t)svb_zigzag_decode_32(in[i]);
    out[i] = (int32_t)acc;
  }
}
