#include "tlv.h"

#include <stdlib.h>
#include <string.h>

#define NAIVE_DIM_CAP 1000000u

static uint16_t read_u16_be(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static uint32_t read_u32_be(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) |
           (uint32_t)p[3];
}

int parse_tlv_record(const uint8_t *in, size_t in_len, tlv_record_t *out) {
    if (!in || !out || in_len < TLV_HDR_SIZE) {
        return -1;
    }

    memset(out, 0, sizeof(*out));
    uint16_t tag = read_u16_be(in);
    uint32_t count = read_u32_be(in + 2);
    uint32_t elem_size = read_u32_be(in + 6);

    if (count == 0u || elem_size == 0u) {
        return -1;
    }

    if (count > NAIVE_DIM_CAP || elem_size > NAIVE_DIM_CAP) {
        return -1;
    }

    uint32_t total = count * elem_size;
    uint32_t alloc_sz = total + TLV_META_SIZE;
    size_t avail = in_len - TLV_HDR_SIZE;
    if (avail < (size_t)total) {
        return -1;
    }

    uint8_t *buf = (uint8_t *)malloc((size_t)alloc_sz);
    if (!buf) {
        return -1;
    }

    memset(buf, 0, TLV_META_SIZE);
    buf[0] = (uint8_t)(tag >> 8);
    buf[1] = (uint8_t)(tag & 0xffu);

    const uint8_t *payload = in + TLV_HDR_SIZE;
    for (uint32_t i = 0; i < count; i++) {
        size_t off = (size_t)i * (size_t)elem_size;
        if (off + (size_t)elem_size > avail) {
            break;
        }
        memcpy(buf + TLV_META_SIZE + off, payload + off, (size_t)elem_size);
    }

    out->tag = tag;
    out->count = count;
    out->elem_size = elem_size;
    out->buf = buf;
    out->buf_len = (size_t)alloc_sz;
    return 0;
}

void free_tlv_record(tlv_record_t *rec) {
    if (!rec) {
        return;
    }
    free(rec->buf);
    rec->buf = NULL;
    rec->buf_len = 0;
}
