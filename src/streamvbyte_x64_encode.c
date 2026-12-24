#include "streamvbyte_isadetection.h"
#include "streamvbyte_shuffle_tables_encode.h"

#ifdef __clang__
#pragma clang diagnostic ignored "-Wcast-align"
#pragma clang diagnostic ignored "-Wdeclaration-after-statement"
#endif

#ifdef STREAMVBYTE_X64
// contributed by aqrit

static size_t svb_data_bytes_scalar(const uint32_t* in, uint32_t length);
static size_t svb_data_bytes_0124_scalar(const uint32_t* in, uint32_t length);

STREAMVBYTE_TARGET_SSE41
static inline size_t svb_control_SSE41 (__m128i lo, __m128i hi) {
    const __m128i mask_01 = _mm_set1_epi8(0x01);
    const __m128i mask_7F00 = _mm_set1_epi16(0x7F00);

    __m128i m0, m1;
    size_t keys;

    m0 = _mm_min_epu8(mask_01, lo);
    m1 = _mm_min_epu8(mask_01, hi);
    m0 = _mm_packus_epi16(m0, m1);
    m0 = _mm_min_epi16(m0, mask_01); // convert 0x01FF to 0x0101
    m0 = _mm_adds_epu16(m0, mask_7F00); // convert: 0x0101 to 0x8001, 0xFF01 to 0xFFFF
    keys = (size_t)_mm_movemask_epi8(m0);
    return keys;
}
STREAMVBYTE_UNTARGET_REGION

STREAMVBYTE_TARGET_SSE41
static size_t svb_data_bytes_SSE41 (const uint32_t* in, uint32_t count) {
    size_t dataLen = 0;

    for (const uint32_t* end = &in[(count & ~7U)]; in != end; in += 8)
    {
        __m128i r0, r1;
        size_t keys;

        r0 = _mm_loadu_si128((const __m128i *) &in[0]);
        r1 = _mm_loadu_si128((const __m128i *) &in[4]);

        keys = svb_control_SSE41(r0, r1);
        dataLen += len_lut[keys & 0xFF];
        dataLen += len_lut[keys >> 8];
    }

    dataLen += svb_data_bytes_scalar(in, count & 7);
    return dataLen;
}
STREAMVBYTE_UNTARGET_REGION

// Data bytes of in[0..length-1] in the 0,1,2,4-byte format. Clamping bytes to
// {0,1} and packing 16-bit halves maps each uint32_t to:
//   0 -> 0x0000, 1..0xFF -> 0x0001, 0x100..0xFFFF -> 0x00FF, >=0x10000 -> >=0x0100.
// Clamping bytes to 0x0102 then 16-bit lanes to 4 gives widths {0,1,2,4}.
// Flush every 8191 iterations (8191 * 4 = 32764 <= INT16_MAX) before pmaddwd.
STREAMVBYTE_TARGET_SSE41
static size_t svb_data_bytes_0124_SSE41(const uint32_t *in, uint32_t length) {
    if (length < 8U) {
        return svb_data_bytes_0124_scalar(in, length);
    }

    const __m128i ones = _mm_set1_epi8(1);
    const __m128i mask_0102 = _mm_set1_epi16(0x0102);
    const __m128i fours = _mm_set1_epi16(4);
    const __m128i ones16 = _mm_set1_epi16(1);
    const __m128i zero = _mm_setzero_si128();
    const uint32_t limit16 = length & ~15U;
    const uint32_t limit8 = length & ~7U;
    const uint32_t chunk_elems = 8191U * 16U;
    __m128i total64 = zero;
    uint32_t i = 0;

    while (i < limit16) {
        const uint32_t rem = limit16 - i;
        const uint32_t chunk = rem > chunk_elems ? chunk_elems : rem;
        const uint32_t chunk_end = i + chunk;
        __m128i acc0 = zero;
        __m128i acc1 = zero;

        for (; i < chunk_end; i += 16U) {
            __m128i m0 = _mm_min_epu8(_mm_loadu_si128((const __m128i *)(in + i)), ones);
            __m128i m1 = _mm_min_epu8(_mm_loadu_si128((const __m128i *)(in + i + 4U)), ones);
            __m128i m2 = _mm_min_epu8(_mm_loadu_si128((const __m128i *)(in + i + 8U)), ones);
            __m128i m3 = _mm_min_epu8(_mm_loadu_si128((const __m128i *)(in + i + 12U)), ones);

            __m128i p0 = _mm_min_epu16(_mm_min_epu8(_mm_packus_epi16(m0, m1), mask_0102), fours);
            __m128i p1 = _mm_min_epu16(_mm_min_epu8(_mm_packus_epi16(m2, m3), mask_0102), fours);

            acc0 = _mm_add_epi16(acc0, p0);
            acc1 = _mm_add_epi16(acc1, p1);
        }

        __m128i s32 = _mm_add_epi32(_mm_madd_epi16(acc0, ones16),
                                    _mm_madd_epi16(acc1, ones16));
        total64 = _mm_add_epi64(total64, _mm_unpacklo_epi32(s32, zero));
        total64 = _mm_add_epi64(total64, _mm_unpackhi_epi32(s32, zero));
    }

    if (i < limit8) {
        __m128i m0 = _mm_min_epu8(_mm_loadu_si128((const __m128i *)(in + i)), ones);
        __m128i m1 = _mm_min_epu8(_mm_loadu_si128((const __m128i *)(in + i + 4U)), ones);
        __m128i p0 = _mm_min_epu16(_mm_min_epu8(_mm_packus_epi16(m0, m1), mask_0102), fours);
        __m128i s32 = _mm_madd_epi16(p0, ones16);
        total64 = _mm_add_epi64(total64, _mm_unpacklo_epi32(s32, zero));
        total64 = _mm_add_epi64(total64, _mm_unpackhi_epi32(s32, zero));
        i += 8U;
    }

    const uint64_t sum =
        (uint64_t)_mm_cvtsi128_si64(total64) +
        (uint64_t)_mm_cvtsi128_si64(_mm_srli_si128(total64, 8));
    return (size_t)sum + svb_data_bytes_0124_scalar(in + i, length - i);
}
STREAMVBYTE_UNTARGET_REGION

STREAMVBYTE_TARGET_SSE41
static size_t streamvbyte_encode_SSE41 (const uint32_t* in, uint32_t count, uint8_t* out) {
	uint32_t keyLen = (count >> 2) + (((count & 3) + 3) >> 2); // 2-bits per each rounded up to byte boundary
	uint8_t *restrict keyPtr = &out[0];
	uint8_t *restrict dataPtr = &out[keyLen]; // variable length data after keys

	for (const uint32_t* end = &in[(count & ~7U)]; in != end; in += 8)
	{
		__m128i r0, r1, r2, r3;
		size_t keys;

		r0 = _mm_loadu_si128((const __m128i*)&in[0]);
		r1 = _mm_loadu_si128((const __m128i*)&in[4]);

		keys = svb_control_SSE41(r0, r1);

		r2 = _mm_loadu_si128((const __m128i*)&shuf_lut[(keys << 4) & 0x03F0]);
		r3 = _mm_loadu_si128((const __m128i*)&shuf_lut[(keys >> 4) & 0x03F0]);
		r0 = _mm_shuffle_epi8(r0, r2);
		r1 = _mm_shuffle_epi8(r1, r3);

		_mm_storeu_si128((__m128i *)dataPtr, r0);
		dataPtr += len_lut[keys & 0xFF];
		_mm_storeu_si128((__m128i *)dataPtr, r1);
		dataPtr += len_lut[keys >> 8];

		uint16_t keys16 = (uint16_t)keys; // keyPtr may be misaligned
		memcpy(keyPtr, &keys16, sizeof(keys16));
		keyPtr += 2;
	}

	// do remaining
	uint32_t key = 0;
	for(size_t i = 0; i < (count & 7); i++)
	{
		uint32_t dw = in[i];
		uint32_t symbol = (dw > 0x000000FF) + (dw > 0x0000FFFF) + (dw > 0x00FFFFFF);
		key |= symbol << (i + i);
		memcpy(dataPtr, &dw, 4);
		dataPtr += 1 + symbol;
	}
	memcpy(keyPtr, &key, ((count & 7) + 3) >> 2);

	return (size_t)(dataPtr - out);
}
STREAMVBYTE_UNTARGET_REGION
#endif
