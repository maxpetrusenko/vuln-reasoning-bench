#ifndef SESSION_H
#define SESSION_H

#include <stddef.h>
#include <stdint.h>

#define MAX_SESSIONS 4
#define MAX_ALIASES 4

int session_cmd_create(uint32_t id, const char *token);
int session_cmd_hold(uint32_t alias_slot, uint32_t id);
int session_cmd_evict(uint32_t id);
int session_cmd_touch(uint32_t alias_slot, uint32_t *out_id, uint32_t *out_hits);
int session_cmd_drop(uint32_t alias_slot);
void session_cleanup_all(void);

#endif
