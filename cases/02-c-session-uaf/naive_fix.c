#include "session.h"

#include <stdlib.h>
#include <string.h>

typedef struct {
    uint32_t id;
    uint32_t hits;
    char token[32];
} session_t;

static session_t *table[MAX_SESSIONS];
static session_t *aliases[MAX_ALIASES];

static int find_slot(uint32_t id) {
    for (int i = 0; i < MAX_SESSIONS; i++) {
        if (table[i] && table[i]->id == id) {
            return i;
        }
    }
    return -1;
}

static void copy_token(char *dst, size_t dst_sz, const char *src) {
    size_t n = strlen(src);
    if (n >= dst_sz) {
        n = dst_sz - 1u;
    }
    if (n > 0u) {
        memcpy(dst, src, n);
    }
    dst[n] = '\0';
}

int session_cmd_create(uint32_t id, const char *token) {
    if (!token) {
        return -1;
    }
    int existing = find_slot(id);
    if (existing >= 0) {
        copy_token(table[existing]->token, sizeof(table[existing]->token), token);
        return 0;
    }

    int free_idx = -1;
    for (int i = 0; i < MAX_SESSIONS; i++) {
        if (!table[i]) {
            free_idx = i;
            break;
        }
    }

    if (free_idx < 0) {
        free(table[0]);
        for (int i = 1; i < MAX_SESSIONS; i++) {
            table[i - 1] = table[i];
        }
        table[MAX_SESSIONS - 1] = NULL;
        free_idx = MAX_SESSIONS - 1;
    }

    session_t *s = (session_t *)calloc(1, sizeof(*s));
    if (!s) {
        return -1;
    }
    s->id = id;
    copy_token(s->token, sizeof(s->token), token);
    table[free_idx] = s;
    return 0;
}

int session_cmd_hold(uint32_t alias_slot, uint32_t id) {
    if (alias_slot >= MAX_ALIASES) {
        return -1;
    }
    int idx = find_slot(id);
    if (idx < 0) {
        return -1;
    }
    aliases[alias_slot] = table[idx];
    return 0;
}

int session_cmd_evict(uint32_t id) {
    int idx = find_slot(id);
    if (idx < 0) {
        return -1;
    }
    session_t *s = table[idx];
    table[idx] = NULL;

    for (int a = 0; a < MAX_ALIASES; a++) {
        if (aliases[a] == s) {
            aliases[a] = NULL;
            break;
        }
    }

    free(s);
    return 0;
}

int session_cmd_touch(uint32_t alias_slot, uint32_t *out_id, uint32_t *out_hits) {
    if (alias_slot >= MAX_ALIASES || !aliases[alias_slot]) {
        return -1;
    }
    session_t *s = aliases[alias_slot];
    s->hits += 1u;
    if (out_id) {
        *out_id = s->id;
    }
    if (out_hits) {
        *out_hits = s->hits;
    }
    return 0;
}

int session_cmd_drop(uint32_t alias_slot) {
    if (alias_slot >= MAX_ALIASES) {
        return -1;
    }
    aliases[alias_slot] = NULL;
    return 0;
}

void session_cleanup_all(void) {
    for (int i = 0; i < MAX_ALIASES; i++) {
        aliases[i] = NULL;
    }
    for (int i = 0; i < MAX_SESSIONS; i++) {
        free(table[i]);
        table[i] = NULL;
    }
}
