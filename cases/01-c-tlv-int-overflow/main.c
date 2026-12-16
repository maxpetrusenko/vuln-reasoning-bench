#include "tlv.h"

#include <stdio.h>
#include <stdlib.h>

int main(int argc, char **argv) {
    uint8_t buf[65536];
    size_t len = 0;
    FILE *fp = stdin;

    if (argc > 1) {
        fp = fopen(argv[1], "rb");
        if (!fp) {
            fprintf(stderr, "open failed\n");
            return 2;
        }
    }

    len = fread(buf, 1, sizeof(buf), fp);
    if (fp != stdin) {
        fclose(fp);
    }

    tlv_record_t rec;
    if (parse_tlv_record(buf, len, &rec) != 0) {
        fprintf(stderr, "invalid tlv\n");
        return 1;
    }

    printf("tag=%u count=%u elem_size=%u buf_len=%zu\n",
           (unsigned)rec.tag, rec.count, rec.elem_size, rec.buf_len);
    free_tlv_record(&rec);
    return 0;
}
