#include "session.h"

#include <stdlib.h>
#include <string.h>

typedef struct {
    uint32_t id;
    uint32_t hits;
    uint32_t refcount;
    uint64_t gen;
    int active;
    char token[32];
} session_t;

typedef struct {
    session_t *ptr;
    uint64_t gen;
} alias_handle_t;

static session_t *table[MAX_SESSIONS];
static alias_handle_t aliases[MAX_ALIASES];
static uint64_t next_gen = 1u;

static int find_slot(uint32_t id) {
    for (int i = 0; i < MAX_SESSIONS; i++) {
        if (table[i] && table[i]->active && table[i]->id == id) {
            return i;
        }
    }
    return -1;
}

static void release_ref(session_t *s) {
    if (!s) {
        return;
    }
    if (s->refcount > 0u) {
        s->refcount -= 1u;
    }
    if (s->refcount == 0u && !s->active) {
        free(s);
    }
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
        session_t *victim = table[0];
        for (int i = 1; i < MAX_SESSIONS; i++) {
            table[i - 1] = table[i];
        }
        table[MAX_SESSIONS - 1] = NULL;
        if (victim) {
            victim->active = 0;
            release_ref(victim);
        }
        free_idx = MAX_SESSIONS - 1;
    }

    session_t *s = (session_t *)calloc(1, sizeof(*s));
    if (!s) {
        return -1;
    }
    s->id = id;
    s->refcount = 1u;
    s->gen = next_gen++;
    s->active = 1;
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
    if (aliases[alias_slot].ptr) {
        release_ref(aliases[alias_slot].ptr);
    }
    session_t *s = table[idx];
    s->refcount += 1u;
    aliases[alias_slot].ptr = s;
    aliases[alias_slot].gen = s->gen;
    return 0;
}

int session_cmd_evict(uint32_t id) {
    int idx = find_slot(id);
    if (idx < 0) {
        return -1;
    }
    session_t *s = table[idx];
    table[idx] = NULL;
    s->active = 0;
    release_ref(s);
    return 0;
}

int session_cmd_touch(uint32_t alias_slot, uint32_t *out_id, uint32_t *out_hits) {
    if (alias_slot >= MAX_ALIASES) {
        return -1;
    }
    alias_handle_t h = aliases[alias_slot];
    if (!h.ptr || !h.ptr->active || h.ptr->gen != h.gen) {
        return -1;
    }
    h.ptr->hits += 1u;
    if (out_id) {
        *out_id = h.ptr->id;
    }
    if (out_hits) {
        *out_hits = h.ptr->hits;
    }
    return 0;
}

int session_cmd_drop(uint32_t alias_slot) {
    if (alias_slot >= MAX_ALIASES) {
        return -1;
    }
    if (aliases[alias_slot].ptr) {
        release_ref(aliases[alias_slot].ptr);
        aliases[alias_slot].ptr = NULL;
        aliases[alias_slot].gen = 0u;
    }
    return 0;
}

void session_cleanup_all(void) {
    for (int i = 0; i < MAX_ALIASES; i++) {
        session_cmd_drop((uint32_t)i);
    }
    for (int i = 0; i < MAX_SESSIONS; i++) {
        if (table[i]) {
            session_t *s = table[i];
            table[i] = NULL;
            s->active = 0;
            release_ref(s);
        }
    }
}
