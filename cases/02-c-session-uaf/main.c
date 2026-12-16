#include "session.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int parse_u32(const char *s, uint32_t *out) {
    char *end = NULL;
    unsigned long val = strtoul(s, &end, 10);
    if (!s[0] || !end || *end != '\0' || val > UINT32_MAX) {
        return -1;
    }
    *out = (uint32_t)val;
    return 0;
}

int main(int argc, char **argv) {
    FILE *fp = stdin;
    if (argc > 1) {
        fp = fopen(argv[1], "r");
        if (!fp) {
            fprintf(stderr, "open failed\n");
            return 2;
        }
    }

    char line[256];
    while (fgets(line, sizeof(line), fp) != NULL) {
        size_t len = strlen(line);
        while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r')) {
            line[--len] = '\0';
        }
        if (len == 0) {
            continue;
        }

        char cmd[32] = {0};
        char arg1[64] = {0};
        char arg2[64] = {0};
        int n = sscanf(line, "%31s %63s %63s", cmd, arg1, arg2);
        if (n < 1) {
            continue;
        }

        if (strcmp(cmd, "CREATE") == 0 && n == 3) {
            uint32_t id = 0;
            if (parse_u32(arg1, &id) != 0 || session_cmd_create(id, arg2) != 0) {
                printf("ERR CREATE\n");
            } else {
                printf("OK CREATE %u\n", id);
            }
        } else if (strcmp(cmd, "HOLD") == 0 && n == 3) {
            uint32_t slot = 0, id = 0;
            if (parse_u32(arg1, &slot) != 0 || parse_u32(arg2, &id) != 0 ||
                session_cmd_hold(slot, id) != 0) {
                printf("ERR HOLD\n");
            } else {
                printf("OK HOLD %u %u\n", slot, id);
            }
        } else if (strcmp(cmd, "EVICT") == 0 && n == 2) {
            uint32_t id = 0;
            if (parse_u32(arg1, &id) != 0 || session_cmd_evict(id) != 0) {
                printf("ERR EVICT\n");
            } else {
                printf("OK EVICT %u\n", id);
            }
        } else if (strcmp(cmd, "TOUCH") == 0 && n == 2) {
            uint32_t slot = 0, id = 0, hits = 0;
            if (parse_u32(arg1, &slot) != 0 ||
                session_cmd_touch(slot, &id, &hits) != 0) {
                printf("ERR TOUCH\n");
            } else {
                printf("OK TOUCH %u %u\n", id, hits);
            }
        } else if (strcmp(cmd, "DROP") == 0 && n == 2) {
            uint32_t slot = 0;
            if (parse_u32(arg1, &slot) != 0 || session_cmd_drop(slot) != 0) {
                printf("ERR DROP\n");
            } else {
                printf("OK DROP %u\n", slot);
            }
        } else {
            printf("ERR CMD\n");
        }
    }

    if (fp != stdin) {
        fclose(fp);
    }
    session_cleanup_all();
    return 0;
}
