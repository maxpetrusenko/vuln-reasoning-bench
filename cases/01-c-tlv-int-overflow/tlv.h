#ifndef TLV_H
#define TLV_H

#include <stddef.h>
#include <stdint.h>

#define TLV_HDR_SIZE 10u
#define TLV_META_SIZE 16u
#define TLV_TAG_DATA 0x01u

typedef struct {
    uint16_t tag;
    uint32_t count;
    uint32_t elem_size;
    uint8_t *buf;
    size_t buf_len;
} tlv_record_t;

int parse_tlv_record(const uint8_t *in, size_t in_len, tlv_record_t *out);
void free_tlv_record(tlv_record_t *rec);

#endif
