/**
 * LAN Sync C ABI — desktop (server/client) and HarmonyOS (client).
 *
 * Link against liblan_sync (feature `ffi`).
 */
#ifndef LAN_SYNC_H
#define LAN_SYNC_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct LanSyncHandle LanSyncHandle;

/** Host business callbacks. Return 0 on success. Output strings/buffers must be
 *  allocated with lansync_alloc_string / lansync_alloc_bytes. */
typedef struct HostNodeCallbacks {
    void *userdata;
    int (*collections)(void *userdata, char **out_json);
    int (*read_snapshot)(void *userdata, const char *collection, const char *cursor,
                         size_t limit, char **out_json);
    int (*apply_snapshot)(void *userdata, const char *items_json, const char *context_json,
                          char **out_json);
    int (*apply_changes)(void *userdata, const char *changes_json, const char *context_json,
                         char **out_json);
    int (*file_stat)(void *userdata, const char *file_id, char **out_json);
    int (*file_read_chunk)(void *userdata, const char *file_id, uint32_t chunk_index,
                           uint8_t **out_buf, size_t *out_len);
    /** 0=继续收分块；1=本地已有相同 sha256，跳过传输；<0=失败。 */
    int (*file_begin)(void *userdata, const char *meta_json);
    int (*file_write_chunk)(void *userdata, const char *file_id, uint32_t chunk_index,
                            const uint8_t *data, size_t len);
    int (*file_complete)(void *userdata, const char *file_id, const char *sha256_hex);
    int (*file_abort)(void *userdata, const char *file_id);
} HostNodeCallbacks;

char *lansync_alloc_string(const char *s);
int lansync_alloc_bytes(const uint8_t *data, size_t len, uint8_t **out_ptr, size_t *out_len);
void lansync_free(void *ptr);
void lansync_free_bytes(uint8_t *ptr, size_t len);

/** Last error message from a failed FFI call. Free with lansync_free. May be NULL. */
char *lansync_last_error(void);

LanSyncHandle *lansync_server_create(const char *data_dir, const char *display_name,
                                     HostNodeCallbacks callbacks);
int lansync_server_start(LanSyncHandle *handle);
int lansync_server_create_pairing(LanSyncHandle *handle, char **out_json);
int lansync_server_approve_pairing(LanSyncHandle *handle);
int lansync_server_reject_pairing(LanSyncHandle *handle);
int lansync_server_list_devices(LanSyncHandle *handle, char **out_json);
int lansync_server_pairing_status(LanSyncHandle *handle, char **out_json);
int lansync_server_cancel_pairing(LanSyncHandle *handle);
/** Returns 0 removed, 1 not found, <0 error. */
int lansync_server_revoke_device(LanSyncHandle *handle, const char *device_id);
int lansync_server_stop(LanSyncHandle *handle);

LanSyncHandle *lansync_client_create(const char *data_dir, const char *display_name,
                                     const char *device_type, HostNodeCallbacks callbacks);
int lansync_client_discover(LanSyncHandle *handle, uint64_t timeout_ms, char **out_json);
int lansync_client_add_manual(LanSyncHandle *handle, const char *host, uint16_t port,
                              char **out_json);
int lansync_client_pair(LanSyncHandle *handle, const char *server_id, const char *passcode);
int lansync_client_connect(LanSyncHandle *handle);
int lansync_client_sync_once(LanSyncHandle *handle, char **out_json);
/** Enqueue local changes JSON array into client outbox before sync_once. Returns count or <0. */
int lansync_client_enqueue_changes(LanSyncHandle *handle, const char *changes_json);
/** Download one file by file_id into host FileReceiver; out_json summary. */
int lansync_client_download_file(LanSyncHandle *handle, const char *file_id, char **out_json);
int lansync_client_pairing_status(LanSyncHandle *handle, char **out_json);
int lansync_client_unpair(LanSyncHandle *handle);

void lansync_destroy(LanSyncHandle *handle);

#ifdef __cplusplus
}
#endif

#endif /* LAN_SYNC_H */
