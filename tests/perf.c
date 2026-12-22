#if defined(__clang__)
#pragma clang diagnostic ignored "-Wc11-extensions"
#pragma clang diagnostic ignored "-Wdeclaration-after-statement"
#elif defined(__GNUC__)
#pragma GCC diagnostic ignored "-Wpedantic"
#pragma GCC diagnostic ignored "-Wdeclaration-after-statement"
#endif

#include "counters/bench.h"
#include "streamvbyte.h"
#include "streamvbyte_zigzag.h"
#include "streamvbytedelta.h"

#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define N 500000U

typedef struct {
  const uint32_t *datain;
  uint8_t *compressedbuffer;
  uint32_t *recovdata;
  size_t compsize;
  size_t cb_size;
  size_t n;
} svb_ctx;

static void bench_encode(void *ud) {
  svb_ctx *ctx = (svb_ctx *)ud;
  ctx->compsize =
      streamvbyte_encode(ctx->datain, (uint32_t)ctx->n, ctx->compressedbuffer);
}

static void bench_decode(void *ud) {
  svb_ctx *ctx = (svb_ctx *)ud;
  size_t r = streamvbyte_decode(ctx->compressedbuffer, ctx->recovdata,
                                (uint32_t)ctx->n);
  (void)r;
}

static void bench_delta_encode(void *ud) {
  svb_ctx *ctx = (svb_ctx *)ud;
  ctx->compsize = streamvbyte_delta_encode(ctx->datain, (uint32_t)ctx->n,
                                           ctx->compressedbuffer, 0);
}

static void bench_delta_decode(void *ud) {
  svb_ctx *ctx = (svb_ctx *)ud;
  size_t r = streamvbyte_delta_decode(ctx->compressedbuffer, ctx->recovdata,
                                      (uint32_t)ctx->n, 0);
  (void)r;
}

static void bench_delta_decode_branchy(void *ud) {
  svb_ctx *ctx = (svb_ctx *)ud;
  size_t r = streamvbyte_delta_decode_branchy(ctx->compressedbuffer, ctx->recovdata,
                                      (uint32_t)ctx->n, 0);
  (void)r;
}

static void bench_decode_branchy(void *ud) {
  svb_ctx *ctx = (svb_ctx *)ud;
  size_t r = streamvbyte_decode_branchy(ctx->compressedbuffer, ctx->recovdata, (uint32_t)ctx->n);
  (void)r;
}

static void bench_decode_unpadded(void *ud) {
  svb_ctx *ctx = (svb_ctx *)ud;
  size_t r = streamvbyte_decode_unpadded(ctx->compressedbuffer, ctx->recovdata, (uint32_t)ctx->n);
  (void)r;
}

static void bench_compressedbytes(void *ud) {
  svb_ctx *ctx = (svb_ctx *)ud;
  ctx->cb_size = streamvbyte_compressedbytes(ctx->datain, (uint32_t)ctx->n);
}

static void bench_compressedbytes_0124(void *ud) {
  svb_ctx *ctx = (svb_ctx *)ud;
  ctx->cb_size =
      streamvbyte_compressedbytes_0124(ctx->datain, (uint32_t)ctx->n);
}

typedef struct {
  int32_t *values;
  uint32_t *encoded;
  size_t n;
} zigzag_ctx;

static void bench_zigzag_encode(void *ud) {
  zigzag_ctx *ctx = (zigzag_ctx *)ud;
  zigzag_encode(ctx->values, ctx->encoded, ctx->n);
}

static void bench_zigzag_decode(void *ud) {
  zigzag_ctx *ctx = (zigzag_ctx *)ud;
  zigzag_decode(ctx->encoded, ctx->values, ctx->n);
}

static void bench_zigzag_delta_encode(void *ud) {
  zigzag_ctx *ctx = (zigzag_ctx *)ud;
  zigzag_delta_encode(ctx->values, ctx->encoded, ctx->n, 0);
}

static void bench_zigzag_delta_decode(void *ud) {
  zigzag_ctx *ctx = (zigzag_ctx *)ud;
  zigzag_delta_decode(ctx->encoded, ctx->values, ctx->n, 0);
}

typedef struct {
  const uint8_t *buf;
  size_t compsize;
  uint32_t n;
  bool valid;
} validate_ctx;

static void bench_validate(void *ud) {
  validate_ctx *ctx = (validate_ctx *)ud;
  ctx->valid = streamvbyte_validate_stream(ctx->buf, ctx->compsize, ctx->n);
}

static void bench_validate_0124(void *ud) {
  validate_ctx *ctx = (validate_ctx *)ud;
  ctx->valid =
      streamvbyte_validate_stream_0124(ctx->buf, ctx->compsize, ctx->n);
}

static void print_aggregate(const char *label, size_t bytes_processed,
                            const counters_event_aggregate *agg,
                            int have_counters) {
  double ns = counters_event_aggregate_elapsed_ns(agg);
  double gbs = ns > 0.0 ? (double)bytes_processed / ns : 0.0;
  double uints_per_sec =
      ns > 0.0 ? (double)(bytes_processed / sizeof(uint32_t)) * 1e9 / ns : 0.0;

  printf("  %-7s %8.0f ns/op  %6.2f GB/s  %12.0f uints/s  iters=%d", label, ns,
         gbs, uints_per_sec, counters_event_aggregate_iteration_count(agg));

  if (have_counters) {
    double instr = counters_event_aggregate_instructions(agg);
    double cycles = counters_event_aggregate_cycles(agg);
    double branches = counters_event_aggregate_branches(agg);
    double branch_misses = counters_event_aggregate_branch_misses(agg);
    double cache_misses = counters_event_aggregate_cache_misses(agg);
    double ipc = cycles > 0.0 ? instr / cycles : 0.0;
    size_t nints = bytes_processed / sizeof(uint32_t);
    double ins_per_int = nints > 0 ? instr / (double)nints : 0.0;
    double cyc_per_int = nints > 0 ? cycles / (double)nints : 0.0;
    printf("  ins=%.0f  cyc=%.0f  IPC=%.2f  ins/int=%.2f  cyc/int=%.2f"
           "  br=%.0f  brmiss=%.0f  cmiss=%.0f",
           instr, cycles, ipc, ins_per_int, cyc_per_int, branches,
           branch_misses, cache_misses);
  }
  printf("\n");
}

static void fill_log_uniform(uint32_t *data, size_t n) {
  for (size_t k = 0; k < n; ++k)
    data[k] = (uint32_t)rand() >> ((uint32_t)31 & (uint32_t)rand());
}

static void fill_full_range(uint32_t *data, size_t n) {
  for (size_t k = 0; k < n; ++k) {
    /* rand() yields at most 31 bits on most platforms; combine two calls. */
    uint32_t hi = (uint32_t)rand();
    uint32_t lo = (uint32_t)rand();
    data[k] = (hi << 16) ^ lo;
  }
}

static void fill_small(uint32_t *data, size_t n) {
  for (size_t k = 0; k < n; ++k)
    data[k] = (uint32_t)rand() & 0xFFu;
}

static void fill_four_byte(uint32_t *data, size_t n) {
  for (size_t k = 0; k < n; ++k) {
    uint32_t hi = (uint32_t)rand();
    uint32_t lo = (uint32_t)rand();
    data[k] = ((hi << 16) ^ lo) | 0x01000000u;
  }
}

static void run_benchmark(const char *title, void (*fill)(uint32_t *, size_t),
                          uint32_t *datain, uint8_t *compressedbuffer,
                          uint32_t *recovdata, int have_counters) {
  srand(12345);
  fill(datain, N);

  svb_ctx ctx;
  ctx.datain = datain;
  ctx.compressedbuffer = compressedbuffer;
  ctx.recovdata = recovdata;
  ctx.compsize = 0;
  ctx.cb_size = 0;
  ctx.n = N;

  counters_bench_parameter params = counters_bench_parameter_default();

  printf("== %s ==\n", title);

  counters_event_aggregate enc = counters_bench(bench_encode, &ctx, &params);
  print_aggregate("encode", N * sizeof(uint32_t), &enc, have_counters);

  size_t compsize = ctx.compsize;

  counters_event_aggregate dec = counters_bench(bench_decode, &ctx, &params);
  print_aggregate("decode", N * sizeof(uint32_t), &dec, have_counters);

  counters_event_aggregate unpadded = counters_bench(bench_decode_unpadded, &ctx, &params);
  print_aggregate("unpadded", N * sizeof(uint32_t), &unpadded, have_counters);

  counters_event_aggregate branchy = counters_bench(bench_decode_branchy, &ctx, &params);
  print_aggregate("branchy", N * sizeof(uint32_t), &branchy, have_counters);

  counters_event_aggregate cbytes_agg =
      counters_bench(bench_compressedbytes, &ctx, &params);
  print_aggregate("cbytes", N * sizeof(uint32_t), &cbytes_agg, have_counters);

  counters_event_aggregate cb0124_agg =
      counters_bench(bench_compressedbytes_0124, &ctx, &params);
  print_aggregate("cb0124", N * sizeof(uint32_t), &cb0124_agg, have_counters);

  size_t compsize2 = streamvbyte_decode(compressedbuffer, recovdata, N);
  if (compsize != compsize2)
    printf("  compsize mismatch: %zu vs %zu\n", compsize, compsize2);
  assert(compsize == compsize2);

  uint32_t k;
  for (k = 0; k < N && datain[k] == recovdata[k]; k++)
    ;
  if (k < N)
    printf("  mismatch at %u before=%u after=%u\n", k, datain[k], recovdata[k]);
  assert(k >= N);

  size_t cb = streamvbyte_compressedbytes(datain, N);
  if (cb != compsize)
    printf("  compressedbytes mismatch: %zu vs %zu\n", cb, compsize);
  assert(cb == compsize);

  size_t cb0124 = streamvbyte_compressedbytes_0124(datain, N);
  size_t enc0124 = streamvbyte_encode_0124(datain, N, compressedbuffer);
  if (cb0124 != enc0124)
    printf("  compressedbytes_0124 mismatch: %zu vs %zu\n", cb0124, enc0124);
  assert(cb0124 == enc0124);

  double ratio = (double)compsize / (double)((size_t)N * sizeof(uint32_t));
  printf("  Compressed %zu bytes down to %zu bytes (ratio = %.3f, %.2f "
         "bits/int).\n\n",
         (size_t)N * sizeof(uint32_t), compsize, ratio,
         8.0 * (double)compsize / (double)N);
}

static void run_delta_benchmark(const char *title,
                                void (*fill)(uint32_t *, size_t),
                                uint32_t *datain, uint8_t *compressedbuffer,
                                uint32_t *recovdata, int have_counters) {
  srand(12345);
  fill(datain, N);
  for (size_t k = 1; k < N; ++k)
    datain[k] += datain[k - 1];

  svb_ctx ctx;
  ctx.datain = datain;
  ctx.compressedbuffer = compressedbuffer;
  ctx.recovdata = recovdata;
  ctx.compsize = 0;
  ctx.cb_size = 0;
  ctx.n = N;

  counters_bench_parameter params = counters_bench_parameter_default();

  printf("== %s ==\n", title);

  counters_event_aggregate enc =
      counters_bench(bench_delta_encode, &ctx, &params);
  print_aggregate("encode", N * sizeof(uint32_t), &enc, have_counters);

  size_t compsize = ctx.compsize;

  counters_event_aggregate dec =
      counters_bench(bench_delta_decode, &ctx, &params);
  print_aggregate("decode", N * sizeof(uint32_t), &dec, have_counters);

  counters_event_aggregate decb =
      counters_bench(bench_delta_decode_branchy, &ctx, &params);
  print_aggregate("branchy", N * sizeof(uint32_t), &decb, have_counters);

  size_t compsize2 =
      streamvbyte_delta_decode(compressedbuffer, recovdata, (uint32_t)N, 0);
  if (compsize != compsize2)
    printf("  compsize mismatch: %zu vs %zu\n", compsize, compsize2);
  assert(compsize == compsize2);

  uint32_t k;
  for (k = 0; k < N && datain[k] == recovdata[k]; k++)
    ;
  if (k < N)
    printf("  mismatch at %u before=%u after=%u\n", k, datain[k], recovdata[k]);
  assert(k >= N);

  double ratio = (double)compsize / (double)((size_t)N * sizeof(uint32_t));
  printf("  Compressed %zu bytes down to %zu bytes (ratio = %.3f, %.2f "
         "bits/int).\n\n",
         (size_t)N * sizeof(uint32_t), compsize, ratio,
         8.0 * (double)compsize / (double)N);
}

static void run_compressedbytes_sizes(uint32_t *datain, int have_counters) {
  const uint32_t sizes[] = {4, 16, 64, 1024, 50000};
  size_t nsizes = sizeof(sizes) / sizeof(sizes[0]);
  counters_bench_parameter params = counters_bench_parameter_default();

  for (size_t i = 0; i < nsizes; ++i) {
    uint32_t n = sizes[i];
    srand(12345);
    fill_log_uniform(datain, n);

    svb_ctx ctx;
    ctx.datain = datain;
    ctx.compressedbuffer = NULL;
    ctx.recovdata = NULL;
    ctx.compsize = 0;
    ctx.cb_size = 0;
    ctx.n = n;

    printf("== compressedbytes log-uniform (n=%u) ==\n", n);

    counters_event_aggregate cbytes_agg =
        counters_bench(bench_compressedbytes, &ctx, &params);
    print_aggregate("cbytes", (size_t)n * sizeof(uint32_t), &cbytes_agg,
                    have_counters);

    counters_event_aggregate cb0124_agg =
        counters_bench(bench_compressedbytes_0124, &ctx, &params);
    print_aggregate("cb0124", (size_t)n * sizeof(uint32_t), &cb0124_agg,
                    have_counters);
    printf("\n");
  }
}

// Each decoder reads what the encoder before it wrote.
static void run_zigzag_benchmark(uint32_t *values, uint32_t *encoded, size_t n,
                                 int have_counters) {
  const struct {
    const char *label;
    void (*bench)(void *);
  } benchmarks[] = {{"enc", bench_zigzag_encode},
                    {"dec", bench_zigzag_decode},
                    {"d-enc", bench_zigzag_delta_encode},
                    {"d-dec", bench_zigzag_delta_decode}};
  counters_bench_parameter params = counters_bench_parameter_default();
  zigzag_ctx ctx = {(int32_t *)values, encoded, n};

  srand(12345);
  fill_full_range(values, n);
  printf("== zigzag full-range int32_t (n=%zu) ==\n", n);
  for (size_t i = 0; i < sizeof(benchmarks) / sizeof(benchmarks[0]); ++i) {
    counters_event_aggregate agg =
        counters_bench(benchmarks[i].bench, &ctx, &params);
    print_aggregate(benchmarks[i].label, n * sizeof(uint32_t), &agg,
                    have_counters);
  }
  printf("\n");
}

static void run_validate_benchmark(uint32_t *datain, uint8_t *compressedbuffer,
                                   uint32_t n, int have_counters) {
  const struct {
    const char *label;
    size_t (*encode)(const uint32_t *, uint32_t, uint8_t *);
    void (*bench)(void *);
  } benchmarks[] = {
      {"validate", streamvbyte_encode, bench_validate},
      {"val0124", streamvbyte_encode_0124, bench_validate_0124}};
  counters_bench_parameter params = counters_bench_parameter_default();
  validate_ctx ctx = {compressedbuffer, 0, n, false};

  srand(12345);
  fill_log_uniform(datain, n);
  printf("== validate log-uniform (n=%u) ==\n", n);
  for (size_t i = 0; i < sizeof(benchmarks) / sizeof(benchmarks[0]); ++i) {
    ctx.compsize = benchmarks[i].encode(datain, n, compressedbuffer);
    ctx.valid = false;
    counters_event_aggregate agg =
        counters_bench(benchmarks[i].bench, &ctx, &params);
    if (!ctx.valid) {
      fprintf(stderr, "  %s failed (n=%u)\n", benchmarks[i].label, n);
      assert(ctx.valid);
      exit(EXIT_FAILURE);
    }
    print_aggregate(benchmarks[i].label, (size_t)n * sizeof(uint32_t), &agg,
                    have_counters);
  }
  printf("\n");
}

int main(void) {
  uint32_t *datain = (uint32_t *)malloc(N * sizeof(uint32_t));
  uint8_t *compressedbuffer = (uint8_t *)malloc((size_t)N * 5);
  uint32_t *recovdata = (uint32_t *)malloc(N * sizeof(uint32_t));
  if (!datain || !compressedbuffer || !recovdata) {
    fprintf(stderr, "allocation failure\n");
    return EXIT_FAILURE;
  }

  int have_counters = counters_has_performance_counters() ? 1 : 0;
  if (!have_counters) {
    fprintf(stderr,
            "Warning: hardware performance counters are unavailable.\n"
            "Timing will be reported, but instruction/cycle/branch/cache-miss\n"
            "counts will be omitted. To enable detailed counters:\n"
            "  Linux: relax perf_event_paranoid, e.g.\n"
            "    sudo sysctl -w kernel.perf_event_paranoid=0\n"
            "    (or run this binary with sudo)\n"
            "  macOS (Apple Silicon): run this binary with sudo to access "
            "kpc.\n\n");
  }

  run_benchmark("log-uniform widths (mixed 1-4 byte)", fill_log_uniform, datain,
                compressedbuffer, recovdata, have_counters);
  run_benchmark("full-range uint32_t (mostly 4-byte)", fill_full_range, datain,
                compressedbuffer, recovdata, have_counters);
  run_benchmark("four-byte values [2^24,2^32) (4-byte)", fill_four_byte, datain,
                compressedbuffer, recovdata, have_counters);
  run_benchmark("small values [0,256) (1-byte)", fill_small, datain,
                compressedbuffer, recovdata, have_counters);

  run_compressedbytes_sizes(datain, have_counters);

  run_delta_benchmark("delta: log-uniform widths (mixed 1-4 byte)",
                      fill_log_uniform, datain, compressedbuffer, recovdata,
                      have_counters);
  run_delta_benchmark("delta: full-range uint32_t (mostly 4-byte)",
                      fill_full_range, datain, compressedbuffer, recovdata,
                      have_counters);
  run_delta_benchmark("delta: small values [0,256) (1-byte)", fill_small,
                      datain, compressedbuffer, recovdata, have_counters);

  run_zigzag_benchmark(datain, recovdata, 4096, have_counters);
  run_zigzag_benchmark(datain, recovdata, N, have_counters);

  run_validate_benchmark(datain, compressedbuffer, 4096, have_counters);
  run_validate_benchmark(datain, compressedbuffer, N, have_counters);

  free(datain);
  free(compressedbuffer);
  free(recovdata);
  return EXIT_SUCCESS;
}
