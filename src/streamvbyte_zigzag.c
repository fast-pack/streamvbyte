#include "streamvbyte_zigzag.h"

static inline uint32_t svb_zigzag_encode_32(uint32_t val) {
  return (val << 1) ^ (0U - (val >> 31));
}

static inline int32_t svb_zigzag_decode_32(uint32_t val) {
  return (int32_t)((val >> 1) ^ (0U - (val & 1U)));
}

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
  // Accumulate as uint32_t: the sum may overflow int32_t (undefined
  // behavior), but wraps around as intended.
  uint32_t acc = (uint32_t)prev;
  for (size_t i = 0; i < N; i++) {
    acc += (uint32_t)svb_zigzag_decode_32(in[i]);
    out[i] = (int32_t)acc;
  }
}
