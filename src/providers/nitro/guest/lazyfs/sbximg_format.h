#ifndef SBXIMG_FORMAT_H
#define SBXIMG_FORMAT_H

#include <stdint.h>

#define SBXIMG_MAGIC "SBXIMG1\0"
#define SBXIMG_MAGIC_LEN 8
#define SBXIMG_VERSION 1
#define SBXIMG_TOC_MAGIC 0x31434F54U /* "TOC1" */

#define SBXIMG_FLAG_TOC_ZSTD (1U << 0)
#define SBXIMG_FLAG_CHUNK_CRC32 (1U << 1)

#define SBXIMG_INODE_FLAG_OPAQUE (1U << 0)
#define SBXIMG_INODE_FLAG_WHITEOUT (1U << 1)

#define SBXIMG_CHUNK_FLAG_ZSTD (1U << 0)
#define SBXIMG_CHUNK_IDX_ZERO 0xFFFFFFFFU

#define SBXIMG_DT_FIFO 1
#define SBXIMG_DT_CHR 2
#define SBXIMG_DT_DIR 4
#define SBXIMG_DT_BLK 6
#define SBXIMG_DT_REG 8
#define SBXIMG_DT_LNK 10

#pragma pack(push, 1)

typedef struct {
    char magic[8];
    uint16_t version;
    uint16_t flags;
    uint32_t chunk_size;
} sbximg_header_t;

typedef struct {
    uint64_t toc_offset;
    uint64_t toc_comp_size;
    uint64_t toc_raw_size;
    uint32_t chunk_size;
    uint32_t flags;
    uint32_t inode_count;
    uint32_t chunk_count;
    uint64_t toc_sha256_lo;
    uint32_t version;
    uint32_t footer_crc32;
    char magic[8];
} sbximg_footer_t;

typedef struct {
    uint32_t toc_magic;
    uint32_t inode_count;
    uint32_t dentry_count;
    uint32_t xattr_count;
    uint32_t extent_count;
    uint32_t chunk_count;
    uint32_t string_table_size;
    uint32_t xattr_value_table_size;
    uint64_t total_logical_bytes;
    uint64_t reserved;
} sbximg_toc_hdr_t;

typedef struct {
    uint64_t size;
    int64_t mtime_ns;
    uint32_t mode;
    uint32_t uid;
    uint32_t gid;
    uint32_t nlink;
    uint32_t rdev;
    uint32_t first_child;
    uint32_t child_count;
    uint32_t first_xattr;
    uint32_t xattr_count;
    uint32_t flags;
    uint64_t reserved;
} sbximg_inode_t;

typedef struct {
    uint32_t child_ino;
    uint32_t name_off;
    uint16_t name_len;
    uint8_t dtype;
    uint8_t reserved;
    uint32_t name_hash;
} sbximg_dentry_t;

typedef struct {
    uint32_t name_off;
    uint16_t name_len;
    uint16_t flags;
    uint32_t val_off;
    uint32_t val_len;
} sbximg_xattr_t;

typedef struct {
    uint32_t chunk_idx;
    uint32_t in_chunk_off;
    uint32_t length;
    uint32_t reserved;
} sbximg_extent_t;

typedef struct {
    uint64_t file_offset;
    uint32_t comp_size;
    uint32_t raw_size;
    uint32_t crc32;
    uint32_t flags;
} sbximg_chunk_t;

#pragma pack(pop)

_Static_assert(sizeof(sbximg_header_t) == 16, "sbximg_header_t must be 16 bytes");
_Static_assert(sizeof(sbximg_footer_t) == 64, "sbximg_footer_t must be 64 bytes");
_Static_assert(sizeof(sbximg_toc_hdr_t) == 48, "sbximg_toc_hdr_t must be 48 bytes");
_Static_assert(sizeof(sbximg_inode_t) == 64, "sbximg_inode_t must be 64 bytes");
_Static_assert(sizeof(sbximg_dentry_t) == 16, "sbximg_dentry_t must be 16 bytes");
_Static_assert(sizeof(sbximg_xattr_t) == 16, "sbximg_xattr_t must be 16 bytes");
_Static_assert(sizeof(sbximg_extent_t) == 16, "sbximg_extent_t must be 16 bytes");
_Static_assert(sizeof(sbximg_chunk_t) == 24, "sbximg_chunk_t must be 24 bytes");

#endif /* SBXIMG_FORMAT_H */
