

#include "streamvbyte_isadetection.h"
#include <string.h> // for memcpy
#ifdef STREAMVBYTE_ARM
#include "streamvbyte_shuffle_tables_decode.h"
#ifdef STREAMVBYTE_IS_ARM64
typedef uint8x16_t decode_t;
#else
typedef uint8x8x2_t decode_t;
#endif
static inline decode_t _decode_neon(const uint8_t key,
                                    const uint8_t *__restrict__ *dataPtrPtr) {

  uint8_t len;
  const uint8_t *pshuf = (const uint8_t *)&shuffleTable[key];
  uint8x16_t decodingShuffle = vld1q_u8(pshuf);

  uint8x16_t compressed = vld1q_u8(*dataPtrPtr);
#ifdef AVOIDLENGTHLOOKUP
  // this avoids the dependency on lengthTable,
  // see https://github.com/lemire/streamvbyte/issues/12
  len = pshuf[12 + (key >> 6)] + 1;
#else
  len = lengthTable[key];
#endif
#ifdef STREAMVBYTE_IS_ARM64
  uint8x16_t data = vqtbl1q_u8(compressed, decodingShuffle);
#else
  uint8x8x2_t codehalves = {{vget_low_u8(compressed), vget_high_u8(compressed)}};

  uint8x8x2_t data = {{vtbl2_u8(codehalves, vget_low_u8(decodingShuffle)),
		       vtbl2_u8(codehalves, vget_high_u8(decodingShuffle))}};
#endif
  *dataPtrPtr += len;
  return data;
}

static void streamvbyte_decode_quad(const uint8_t *__restrict__ *dataPtrPtr,
                                    uint8_t key, uint32_t *__restrict__ out) {
  decode_t data =_decode_neon( key, dataPtrPtr );
#ifdef STREAMVBYTE_IS_ARM64
  vst1q_u8((uint8_t *) out, data);
#else
  vst1_u8((uint8_t *) out, data.val[0]);
  vst1_u8((uint8_t *) (out + 2), data.val[1]);
#endif
}

static const uint8_t *svb_decode_vector(uint32_t *__restrict__ out,
                                        const uint8_t *__restrict__ keyPtr,
                                        const uint8_t *__restrict__ dataPtr,
                                        uint32_t count) {
  uint32_t keybytes = count / 4;
  while (keybytes >= 8) {
    // Load 8 keys (32 integers) at once and consume them from a register.
    uint64_t keys;
    memcpy(&keys, keyPtr, sizeof(keys));
    // Keep this loop rolled: when the compiler unrolls it, decoding is
    // 10-15% slower on Apple M4 (both clang and GCC). Note that the opposite
    // holds on x64, where the hand-unrolled loop is faster.
#if defined(__clang__)
#pragma clang loop unroll(disable)
#elif defined(__GNUC__)
#pragma GCC unroll 1
#endif
    for (uint32_t i = 0; i < 8; i++) {
      streamvbyte_decode_quad(&dataPtr, (uint8_t)keys, out + 4 * i);
      keys >>= 8;
    }
    out += 32;
    keyPtr += 8;
    keybytes -= 8;
  }
  for (uint32_t i = 0; i < keybytes; i++)
    streamvbyte_decode_quad(&dataPtr, keyPtr[i], out + 4 * i);

  return dataPtr;
}

// Same as svb_decode_vector, but blocks of 32 integers that are all 1-byte
// (8 key bytes equal to 0x00) or all 4-byte (8 key bytes equal to 0xFF) take
// dedicated fast paths. Much faster on such data, but these branches mispredict
// when only some blocks qualify, so this kernel is only used by the *_branchy
// functions.
static const uint8_t *svb_decode_vector_branchy(uint32_t *__restrict__ out,
                                                const uint8_t *__restrict__ keyPtr,
                                                const uint8_t *__restrict__ dataPtr,
                                                uint32_t count) {
  uint32_t keybytes = count / 4;
  while (keybytes >= 8) {
    uint64_t keys;
    memcpy(&keys, keyPtr, sizeof(keys));
    if (keys == 0) { // 32 1-byte integers
      const uint8x16_t v0 = vld1q_u8(dataPtr);
      const uint8x16_t v1 = vld1q_u8(dataPtr + 16);
      const uint16x8_t a = vmovl_u8(vget_low_u8(v0));
      const uint16x8_t b = vmovl_u8(vget_high_u8(v0));
      const uint16x8_t c = vmovl_u8(vget_low_u8(v1));
      const uint16x8_t d = vmovl_u8(vget_high_u8(v1));
      vst1q_u32(out + 0, vmovl_u16(vget_low_u16(a)));
      vst1q_u32(out + 4, vmovl_u16(vget_high_u16(a)));
      vst1q_u32(out + 8, vmovl_u16(vget_low_u16(b)));
      vst1q_u32(out + 12, vmovl_u16(vget_high_u16(b)));
      vst1q_u32(out + 16, vmovl_u16(vget_low_u16(c)));
      vst1q_u32(out + 20, vmovl_u16(vget_high_u16(c)));
      vst1q_u32(out + 24, vmovl_u16(vget_low_u16(d)));
      vst1q_u32(out + 28, vmovl_u16(vget_high_u16(d)));
      dataPtr += 32;
    } else if (keys == ~UINT64_C(0)) { // 32 4-byte integers: a plain copy
      for (int i = 0; i < 8; i++)
        vst1q_u8((uint8_t *)(out + 4 * i), vld1q_u8(dataPtr + 16 * i));
      dataPtr += 128;
    } else {
#if defined(__clang__)
#pragma clang loop unroll(disable)
#elif defined(__GNUC__)
#pragma GCC unroll 1
#endif
      for (uint32_t i = 0; i < 8; i++) {
        streamvbyte_decode_quad(&dataPtr, (uint8_t)keys, out + 4 * i);
        keys >>= 8;
      }
    }
    out += 32;
    keyPtr += 8;
    keybytes -= 8;
  }
  for (uint32_t i = 0; i < keybytes; i++)
    streamvbyte_decode_quad(&dataPtr, keyPtr[i], out + 4 * i);

  return dataPtr;
}

#ifdef STREAMVBYTE_IS_ARM64
static uint64_t svb_validate_vector(const uint8_t *keyPtr, uint32_t vecs) {
  const uint8x16_t mask_aa = vdupq_n_u8(0xAA);
  uint64_t total = 0;

  uint32_t remaining = vecs;
  while (remaining > 0) {
    // vcntq_u8 adds at most 8 per vector, so 31 * 8 = 248 <= 255.
    uint32_t chunk = remaining > 31U ? 31U : remaining;
    uint8x16_t acc_pop = vdupq_n_u8(0);
    uint8x16_t acc_hi = vdupq_n_u8(0);
    for (uint32_t i = 0; i < chunk; i++) {
      uint8x16_t k = vld1q_u8(keyPtr);
      acc_pop = vaddq_u8(acc_pop, vcntq_u8(k));
      acc_hi = vaddq_u8(acc_hi, vcntq_u8(vandq_u8(k, mask_aa)));
      keyPtr += 16;
    }
    total += (uint64_t)vaddlvq_u8(acc_pop) + (uint64_t)vaddlvq_u8(acc_hi);
    remaining -= chunk;
  }

  return total + (uint64_t)vecs * 64;
}
#endif
#endif
