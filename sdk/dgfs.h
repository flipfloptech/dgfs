/*
 * dgfs Direct-Bypass C Client SDK (sdk/dgfs.h; charter §12 Rung 10).
 *
 * Allows HPC, MPI-IO, and AI training frameworks (PyTorch DataLoader, C/C++,
 * Python ctypes) to bypass the kernel FUSE hop for direct TiKV metadata +
 * native data-in-place I/O, instant O(1) CoW checkpoint cloning, and
 * data-locality inspection (`dgfs_fiemap`).
 *
 * Return convention: 0 on success, negative POSIX errno (-ENOENT, -EACCES, ...)
 * on failure.
 */

#ifndef DGFS_H
#define DGFS_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct dgfs_client dgfs_client_t;

typedef struct dgfs_stat {
    uint64_t ino;
    uint64_t size;
    uint64_t alloc_bytes;
    uint32_t mode;
    uint32_t uid;
    uint32_t gid;
    uint32_t nlink;
    uint32_t backend_id;
    int64_t  atime_ns;
    int64_t  mtime_ns;
    int64_t  ctime_ns;
} dgfs_stat_t;

typedef struct dgfs_binding_info {
    uint32_t backend_id;
    uint32_t backend_kind;    /* 1 = mounted (local/nfs/smb), 2 = s3 */
    uint32_t flags;           /* bit 0=dirty_overlay, 1=rename_pending, 2=cow_shared */
    uint32_t reserved0;
    uint64_t backend_size;
    uint64_t materialization_gen;
    char     physical_key[512];
    char     etag[128];
} dgfs_binding_info_t;

/* Return static NUL-terminated library version string. */
const char* dgfs_version(void);

/* Connect directly to TiKV/PD, verify Ed25519 RBAC & backend signatures, and
 * auto-discover/verify locally mounted backends via `.dgfs-backend-id` +
 * `/proc/self/mountinfo`. Returns NULL on authentication or connection failure. */
dgfs_client_t* dgfs_connect(
    const char* pd_addr,
    const char* cluster_pubkey_hex,
    uint32_t ns_id,
    uint64_t principal_id
);

/* Release all sockets, backend handles, and memory. Safe to pass NULL. */
void dgfs_close(dgfs_client_t* client);

/* Stat a global POSIX path (e.g. "/s3/checkpoints/model.bin"). */
int dgfs_stat(dgfs_client_t* client, const char* path, dgfs_stat_t* out);

/* Direct positional read bypassing FUSE. */
int dgfs_pread(
    dgfs_client_t* client,
    const char* path,
    uint64_t offset,
    void* buf,
    size_t len,
    size_t* out_read
);

/* Direct positional write (creates regular file if missing) bypassing FUSE. */
int dgfs_pwrite(
    dgfs_client_t* client,
    const char* path,
    uint64_t offset,
    const void* buf,
    size_t len,
    size_t* out_written
);

/* Instant O(1) Copy-on-Write clone (zero bytes copied on clean same-backend files!). */
int dgfs_clone(dgfs_client_t* client, const char* src_path, const char* dst_path);

/* Inspect exact physical backend placement, native key, ETag, and CoW/WAL state. */
int dgfs_fiemap(dgfs_client_t* client, const char* path, dgfs_binding_info_t* out);

#ifdef __cplusplus
}
#endif

#endif /* DGFS_H */
