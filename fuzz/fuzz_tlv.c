#include "tlv.h"

#include <stddef.h>
#include <stdint.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    tlv_record_t rec;
    if (parse_tlv_record(data, size, &rec) == 0) {
        free_tlv_record(&rec);
    }
    return 0;
}

#ifdef FUZZ_STANDALONE
#include <stdio.h>
#include <string.h>

#define FUZZ_ITERATIONS 256

static uint64_t next_u64(uint64_t *state) {
    uint64_t x = *state;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    *state = x;
    return x * UINT64_C(0x2545F4914F6CDD1D);
}

static void write_u16_be(uint8_t *dst, uint16_t v) {
    dst[0] = (uint8_t)(v >> 8);
    dst[1] = (uint8_t)(v & 0xffu);
}

static void write_u32_be(uint8_t *dst, uint32_t v) {
    dst[0] = (uint8_t)(v >> 24);
    dst[1] = (uint8_t)((v >> 16) & 0xffu);
    dst[2] = (uint8_t)((v >> 8) & 0xffu);
    dst[3] = (uint8_t)(v & 0xffu);
}

static void fill_prng_bytes(uint64_t *state, uint8_t *dst, size_t len) {
    for (size_t i = 0; i < len; i++) {
        dst[i] = (uint8_t)(next_u64(state) & 0xffu);
    }
}

int main(void) {
    uint64_t prng = UINT64_C(0x20261216CAFEBABE);
    uint8_t pkt[512];

    for (int iter = 0; iter < FUZZ_ITERATIONS; iter++) {
        memset(pkt, 0, sizeof(pkt));
        size_t pkt_len = 0;
        int mode = iter % 4;
        uint64_t r = next_u64(&prng);
        uint16_t tag = (uint16_t)(r & 0xffffu);

        if (mode == 0) {
            /* Short headers, including empty and NULL input edge cases. */
            if (iter == 0) {
                if (LLVMFuzzerTestOneInput(NULL, 0) != 0) {
                    return 1;
                }
                continue;
            }
            pkt_len = (size_t)(r % TLV_HDR_SIZE);
            fill_prng_bytes(&prng, pkt, pkt_len);
        } else if (mode == 1) {
            /* Zero count and/or zero elem_size dimensions. */
            uint32_t nonzero = (uint32_t)((r >> 16) % 16u) + 1u;
            uint32_t count = ((iter / 4) % 3 == 0) ? 0u : nonzero;
            uint32_t elem_size = ((iter / 4) % 3 == 1) ? 0u : (((iter / 4) % 3 == 2) ? 0u : nonzero);
            write_u16_be(pkt, tag);
            write_u32_be(pkt + 2, count);
            write_u32_be(pkt + 6, elem_size);
            size_t extra = (size_t)((r >> 32) % 32u);
            pkt_len = TLV_HDR_SIZE + extra;
            fill_prng_bytes(&prng, pkt + TLV_HDR_SIZE, extra);
        } else if (mode == 2) {
            /* Misaligned payload lengths and 32-bit multiplication wrap boundaries. */
            static const uint32_t wrap_counts[] = {
                0x10000001u, 0x40000001u, 0x80000001u, 0x00010000u, 0xffffffffu
            };
            static const uint32_t wrap_elems[] = {
                16u, 4u, 2u, 0x00010000u, 0xffffffffu
            };
            int sub = (iter / 4) % 2;
            if (sub == 0) {
                size_t idx = (size_t)((r >> 8) % 5u);
                write_u16_be(pkt, tag);
                write_u32_be(pkt + 2, wrap_counts[idx]);
                write_u32_be(pkt + 6, wrap_elems[idx]);
                size_t extra = (size_t)((r >> 24) % 64u);
                pkt_len = TLV_HDR_SIZE + extra;
                fill_prng_bytes(&prng, pkt + TLV_HDR_SIZE, extra);
            } else {
                uint32_t count = (uint32_t)((r >> 8) % 6u) + 2u;
                uint32_t elem_size = (uint32_t)((r >> 16) % 15u) + 3u;
                size_t total = (size_t)count * (size_t)elem_size;
                size_t avail = (total > 1u) ? (total - 1u - (size_t)(r % 3u)) : 0u;
                if (avail >= total) {
                    avail = total - 1u;
                }
                write_u16_be(pkt, tag);
                write_u32_be(pkt + 2, count);
                write_u32_be(pkt + 6, elem_size);
                pkt_len = TLV_HDR_SIZE + avail;
                fill_prng_bytes(&prng, pkt + TLV_HDR_SIZE, avail);
            }
        } else {
            /* Valid headers with complete matching payloads. */
            uint32_t count = (uint32_t)((r >> 8) % 8u) + 1u;
            uint32_t elem_size = (uint32_t)((r >> 16) % 32u) + 1u;
            size_t total = (size_t)count * (size_t)elem_size;
            write_u16_be(pkt, tag);
            write_u32_be(pkt + 2, count);
            write_u32_be(pkt + 6, elem_size);
            pkt_len = TLV_HDR_SIZE + total;
            fill_prng_bytes(&prng, pkt + TLV_HDR_SIZE, total);
        }

        if (LLVMFuzzerTestOneInput(pkt, pkt_len) != 0) {
            return 1;
        }
    }

    printf("{\"fuzz_tlv_pass\": true, \"iterations\": %d}\n", FUZZ_ITERATIONS);
    return 0;
}
#endif
