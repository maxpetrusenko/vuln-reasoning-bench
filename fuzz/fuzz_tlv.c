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
int main(void) {
    const uint8_t valid_pkt[] = {
        0x00, 0x01,
        0x00, 0x00, 0x00, 0x02,
        0x00, 0x00, 0x00, 0x04,
        'a', 'b', 'c', 'd',
        'e', 'f', 'g', 'h'
    };
    const uint8_t short_pkt[] = {0x00, 0x01, 0x00};

    LLVMFuzzerTestOneInput(valid_pkt, sizeof(valid_pkt));
    LLVMFuzzerTestOneInput(short_pkt, sizeof(short_pkt));
    return 0;
}
#endif
