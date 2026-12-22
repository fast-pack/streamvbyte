#include "streamvbyte_zigzag.h"
#include "streamvbyte_isadetection.h"

static inline
uint32_t svb_zigzag_encode_32 (uint32_t val) {
	return (val + val) ^ (uint32_t)((int32_t)val >> 31);
}

void zigzag_encode(const int32_t * in, uint32_t * out, size_t N) {
    for(size_t i = 0; i < N; i++)
      out[i] = svb_zigzag_encode_32((uint32_t)in[i]);
}

void zigzag_delta_encode(const int32_t * in, uint32_t * out, size_t N, int32_t prev) {
    for (size_t i = 0; i < N; i++) {
      // Subtract as uint32_t: the difference of two int32_t values may
      // overflow int32_t (undefined behavior), but wraps around as intended.
      int32_t cur = in[i]; // read before writing out[i]: in and out may be equal
      out[i] = svb_zigzag_encode_32((uint32_t)cur - (uint32_t)prev);
      prev = cur;
    }
}

static inline
int32_t svb_zigzag_decode_32 (uint32_t val) {
	return (val >> 1) ^ (0-(val & 1));
}


void zigzag_decode(const uint32_t * in, int32_t * out, size_t N) {
    for(size_t i = 0; i < N; i++)
      out[i] = svb_zigzag_decode_32(in[i]);
}

// svb_zigzag_delta_decode_blocks decodes as many blocks of 8 integers as
// possible, updates the running total *acc, and returns the number of integers
// decoded. The prefix sums within each block do not depend on the running
// total, which keeps the loop-carried dependency short.
#if defined(STREAMVBYTE_X64)
// Zigzag-decodes 4 integers and returns their prefix sums.
static inline __m128i svb_zigzag_prefix_sse2(const uint32_t *in) {
  __m128i v = _mm_loadu_si128((const __m128i *)(const void *)in);
  __m128i sign = _mm_srai_epi32(_mm_slli_epi32(v, 31), 31);
  v = _mm_xor_si128(_mm_srli_epi32(v, 1), sign);
  v = _mm_add_epi32(v, _mm_slli_si128(v, 4));
  return _mm_add_epi32(v, _mm_slli_si128(v, 8));
}

static size_t svb_zigzag_delta_decode_blocks(const uint32_t *in, int32_t *out,
                                             size_t N, uint32_t *acc) {
  size_t i = 0;
  __m128i prev = _mm_set1_epi32((int32_t)*acc);
  for (; i + 8 <= N; i += 8) {
    __m128i a = svb_zigzag_prefix_sse2(in + i);
    __m128i b = svb_zigzag_prefix_sse2(in + i + 4);
    b = _mm_add_epi32(b, _mm_shuffle_epi32(a, 0xFF));
    a = _mm_add_epi32(a, prev);
    b = _mm_add_epi32(b, prev);
    _mm_storeu_si128((__m128i *)(void *)(out + i), a);
    _mm_storeu_si128((__m128i *)(void *)(out + i + 4), b);
    prev = _mm_shuffle_epi32(b, 0xFF);
  }
  *acc = (uint32_t)_mm_cvtsi128_si32(prev);
  return i;
}
#elif defined(STREAMVBYTE_IS_ARM64)
// Zigzag-decodes 4 integers and returns their prefix sums.
static inline uint32x4_t svb_zigzag_prefix_neon(const uint32_t *in) {
  const uint32x4_t zero = vdupq_n_u32(0);
  uint32x4_t v = vld1q_u32(in);
  uint32x4_t sign = vsubq_u32(zero, vandq_u32(v, vdupq_n_u32(1)));
  v = veorq_u32(vshrq_n_u32(v, 1), sign);
  v = vaddq_u32(v, vextq_u32(zero, v, 3));
  return vaddq_u32(v, vextq_u32(zero, v, 2));
}

static size_t svb_zigzag_delta_decode_blocks(const uint32_t *in, int32_t *out,
                                             size_t N, uint32_t *acc) {
  size_t i = 0;
  uint32x4_t prev = vdupq_n_u32(*acc);
  for (; i + 8 <= N; i += 8) {
    uint32x4_t a = svb_zigzag_prefix_neon(in + i);
    uint32x4_t b = svb_zigzag_prefix_neon(in + i + 4);
    b = vaddq_u32(b, vdupq_laneq_u32(a, 3));
    a = vaddq_u32(a, prev);
    b = vaddq_u32(b, prev);
    vst1q_s32(out + i, vreinterpretq_s32_u32(a));
    vst1q_s32(out + i + 4, vreinterpretq_s32_u32(b));
    prev = vdupq_laneq_u32(b, 3);
  }
  *acc = vgetq_lane_u32(prev, 0);
  return i;
}
#else
static size_t svb_zigzag_delta_decode_blocks(const uint32_t *in, int32_t *out,
                                             size_t N, uint32_t *acc) {
  (void)in, (void)out, (void)N, (void)acc;
  return 0;
}
#endif

void zigzag_delta_decode(const uint32_t * in, int32_t * out, size_t N, int32_t prev) {
    // Accumulate as uint32_t: the sum may overflow int32_t (undefined
    // behavior), but wraps around as intended.
    uint32_t acc = (uint32_t)prev;
    size_t i = svb_zigzag_delta_decode_blocks(in, out, N, &acc);
    for(; i < N; i++) {
      acc += (uint32_t)svb_zigzag_decode_32(in[i]);
      out[i] = (int32_t)acc;
    }
}
