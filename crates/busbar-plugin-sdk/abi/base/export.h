typedef struct {
    uint64_t accepted;
} bbc_export_ack;
_Static_assert(sizeof(bbc_export_ack) == 8 && _Alignof(bbc_export_ack) == 8 && offsetof(bbc_export_ack, accepted) == 0, "bbc_export_ack");
typedef struct {
    uint32_t dest;
    uint32_t _r;
} bbc_export_append_rec;
_Static_assert(sizeof(bbc_export_append_rec) == 8 && _Alignof(bbc_export_append_rec) == 4 && offsetof(bbc_export_append_rec, dest) == 0 && offsetof(bbc_export_append_rec, _r) == 4, "bbc_export_append_rec");
typedef struct {
    uint8_t node[16];
    uint64_t first;
    uint64_t last;
    uint8_t prev_hash[32];
    uint8_t last_hash[32];
} bbc_export_audit_batch_rec;
_Static_assert(sizeof(bbc_export_audit_batch_rec) == 96 && _Alignof(bbc_export_audit_batch_rec) == 8 && offsetof(bbc_export_audit_batch_rec, node) == 0 && offsetof(bbc_export_audit_batch_rec, first) == 16 && offsetof(bbc_export_audit_batch_rec, last) == 24 && offsetof(bbc_export_audit_batch_rec, prev_hash) == 32 && offsetof(bbc_export_audit_batch_rec, last_hash) == 64, "bbc_export_audit_batch_rec");
typedef struct {
    uint64_t max_bytes;
    uint32_t max_lines;
    uint32_t _r;
} bbc_export_audit_bounds_rec;
_Static_assert(sizeof(bbc_export_audit_bounds_rec) == 16 && _Alignof(bbc_export_audit_bounds_rec) == 8 && offsetof(bbc_export_audit_bounds_rec, max_bytes) == 0 && offsetof(bbc_export_audit_bounds_rec, max_lines) == 8 && offsetof(bbc_export_audit_bounds_rec, _r) == 12, "bbc_export_audit_bounds_rec");
typedef struct {
    uint8_t node[16];
    uint64_t position;
    uint8_t hash[32];
} bbc_export_audit_mark_rec;
_Static_assert(sizeof(bbc_export_audit_mark_rec) == 56 && _Alignof(bbc_export_audit_mark_rec) == 8 && offsetof(bbc_export_audit_mark_rec, node) == 0 && offsetof(bbc_export_audit_mark_rec, position) == 16 && offsetof(bbc_export_audit_mark_rec, hash) == 24, "bbc_export_audit_mark_rec");
typedef struct {
    uint32_t level;
    uint32_t recheck_s;
} bbc_export_custody_rec;
_Static_assert(sizeof(bbc_export_custody_rec) == 8 && _Alignof(bbc_export_custody_rec) == 4 && offsetof(bbc_export_custody_rec, level) == 0 && offsetof(bbc_export_custody_rec, recheck_s) == 4, "bbc_export_custody_rec");
typedef struct {
    uint64_t pending_capacity;
} bbc_export_delivery_rec;
_Static_assert(sizeof(bbc_export_delivery_rec) == 8 && _Alignof(bbc_export_delivery_rec) == 8 && offsetof(bbc_export_delivery_rec, pending_capacity) == 0, "bbc_export_delivery_rec");
typedef struct {
    uint32_t kind;
    uint32_t _r;
} bbc_export_family_rec;
_Static_assert(sizeof(bbc_export_family_rec) == 8 && _Alignof(bbc_export_family_rec) == 4 && offsetof(bbc_export_family_rec, kind) == 0 && offsetof(bbc_export_family_rec, _r) == 4, "bbc_export_family_rec");
typedef struct {
    uint64_t retention_s;
    uint64_t key_gauge_limit;
} bbc_export_recorder_rec;
_Static_assert(sizeof(bbc_export_recorder_rec) == 16 && _Alignof(bbc_export_recorder_rec) == 8 && offsetof(bbc_export_recorder_rec, retention_s) == 0 && offsetof(bbc_export_recorder_rec, key_gauge_limit) == 8, "bbc_export_recorder_rec");
typedef struct {
    double value;
    double bound;
    uint64_t ts_ms;
    uint32_t role;
    uint32_t _r;
} bbc_export_sample_rec;
_Static_assert(sizeof(bbc_export_sample_rec) == 32 && _Alignof(bbc_export_sample_rec) == 8 && offsetof(bbc_export_sample_rec, value) == 0 && offsetof(bbc_export_sample_rec, bound) == 8 && offsetof(bbc_export_sample_rec, ts_ms) == 16 && offsetof(bbc_export_sample_rec, role) == 24 && offsetof(bbc_export_sample_rec, _r) == 28, "bbc_export_sample_rec");
typedef struct {
    uint32_t scope;
    uint32_t _r;
} bbc_export_scope_rec;
_Static_assert(sizeof(bbc_export_scope_rec) == 8 && _Alignof(bbc_export_scope_rec) == 4 && offsetof(bbc_export_scope_rec, scope) == 0 && offsetof(bbc_export_scope_rec, _r) == 4, "bbc_export_scope_rec");
#define BBC_EXPORT_ABI ((uint32_t)3u)
#define BBC_EXPORT_AUDIT_HEADS_MAX ((uint32_t)0x1000u)
#define BBC_EXPORT_CALL_00_DELIVER "chain;head=u32@0,u64@8,u32@16,u32@20;texts=0;blobs=bytes"
#define BBC_EXPORT_CALL_01_RENDER "call;head=u32@0;texts=0;blobs=bytes"
#define BBC_EXPORT_CALL_02_CONFIRM "chain;head=u64@0;texts=0;blobs="
#define BBC_EXPORT_CUSTODY_ACCEPTED ((uint32_t)0x1u)
#define BBC_EXPORT_CUSTODY_DURABLE ((uint32_t)0x2u)
#define BBC_EXPORT_CUSTODY_INDEXED ((uint32_t)0x3u)
#define BBC_EXPORT_CUSTODY_NONE ((uint32_t)0x0u)
#define BBC_EXPORT_FAMILY_COUNTER ((uint32_t)0x1u)
#define BBC_EXPORT_FAMILY_GAUGE ((uint32_t)0x2u)
#define BBC_EXPORT_FAMILY_HISTOGRAM ((uint32_t)0x3u)
#define BBC_EXPORT_FAMILY_SUMMARY ((uint32_t)0x4u)
#define BBC_EXPORT_FB_SPAN_RECORDS ((uint64_t)0x1ull)
#define BBC_EXPORT_KIND ((uint32_t)5u)
#define BBC_EXPORT_M_CONFIRM ((uint64_t)0x4ull)
#define BBC_EXPORT_M_DELIVER ((uint64_t)0x1ull)
#define BBC_EXPORT_M_RENDER ((uint64_t)0x2ull)
#define BBC_EXPORT_REQUIRED ((uint64_t)0x0ull)
#define BBC_EXPORT_RETIRED ""
#define BBC_EXPORT_RETIRED_STREAMS {((uint32_t)0x7u), ((uint32_t)0x8u)}
#define BBC_EXPORT_SAMPLE_BUCKET ((uint32_t)0x1u)
#define BBC_EXPORT_SAMPLE_COUNT ((uint32_t)0x4u)
#define BBC_EXPORT_SAMPLE_QUANTILE ((uint32_t)0x2u)
#define BBC_EXPORT_SAMPLE_SUM ((uint32_t)0x3u)
#define BBC_EXPORT_SAMPLE_VALUE ((uint32_t)0x0u)
#define BBC_EXPORT_SCOPE_HOOKS ((uint32_t)0x2u)
#define BBC_EXPORT_SCOPE_METRICS ((uint32_t)0x1u)
#define BBC_EXPORT_SESSION ((uint32_t)0u)
#define BBC_EXPORT_START_FACTS {((uint16_t)0x0109u), ((uint16_t)0x0104u)}
#define BBC_EXPORT_STREAM_AUDIT ((uint32_t)0x100u)
#define BBC_EXPORT_STREAM_CONTENT ((uint32_t)0x9u)
#define BBC_EXPORT_STREAM_COSTS ((uint32_t)0x3u)
#define BBC_EXPORT_STREAM_COUNT ((uint32_t)0xAu)
#define BBC_EXPORT_STREAM_EVENTS ((uint32_t)0x5u)
#define BBC_EXPORT_STREAM_IDENTITY ((uint32_t)0x6u)
#define BBC_EXPORT_STREAM_LOGS ((uint32_t)0x1u)
#define BBC_EXPORT_STREAM_METRICS ((uint32_t)0x0u)
#define BBC_EXPORT_STREAM_ROUTING ((uint32_t)0x4u)
#define BBC_EXPORT_STREAM_TRACES ((uint32_t)0x2u)
#define BBC_EXPORT_STRUCT_ACK "size=8;align=8;accepted:u64@0"
#define BBC_EXPORT_STRUCT_APPEND_REC "size=8;align=4;dest:u32@0;_r:u32@4"
#define BBC_EXPORT_STRUCT_AUDIT_BATCH_REC "size=96;align=8;node:u8[16]@0;first:u64@16;last:u64@24;prev_hash:u8[32]@32;last_hash:u8[32]@64"
#define BBC_EXPORT_STRUCT_AUDIT_BOUNDS_REC "size=16;align=8;max_bytes:u64@0;max_lines:u32@8;_r:u32@12"
#define BBC_EXPORT_STRUCT_AUDIT_MARK_REC "size=56;align=8;node:u8[16]@0;position:u64@16;hash:u8[32]@24"
#define BBC_EXPORT_STRUCT_CUSTODY_REC "size=8;align=4;level:u32@0;recheck_s:u32@4"
#define BBC_EXPORT_STRUCT_DELIVERY_REC "size=8;align=8;pending_capacity:u64@0"
#define BBC_EXPORT_STRUCT_FAMILY_REC "size=8;align=4;kind:u32@0;_r:u32@4"
#define BBC_EXPORT_STRUCT_RECORDER_REC "size=16;align=8;retention_s:u64@0;key_gauge_limit:u64@8"
#define BBC_EXPORT_STRUCT_SAMPLE_REC "size=32;align=8;value:f64@0;bound:f64@8;ts_ms:u64@16;role:u32@24;_r:u32@28"
#define BBC_EXPORT_STRUCT_SCOPE_REC "size=8;align=4;scope:u32@0;_r:u32@4"
#define BBC_EXPORT_TAG_ACK ((uint16_t)0x0100u)
#define BBC_EXPORT_TAG_APPEND ((uint16_t)0x0103u)
#define BBC_EXPORT_TAG_AUDIT_ACK ((uint16_t)0x0106u)
#define BBC_EXPORT_TAG_AUDIT_BATCH ((uint16_t)0x0105u)
#define BBC_EXPORT_TAG_AUDIT_GAP ((uint16_t)0x0107u)
#define BBC_EXPORT_TAG_AUDIT_HEAD ((uint16_t)0x0109u)
#define BBC_EXPORT_TAG_AUDIT_NOT_DURABLE ((uint16_t)0x0108u)
#define BBC_EXPORT_TAG_BODY ((uint16_t)0x0102u)
#define BBC_EXPORT_TAG_CONTENT_TYPE ((uint16_t)0x0101u)
#define BBC_EXPORT_TAG_CUSTODY ((uint16_t)0x0104u)
#define BBC_EXPORT_TAG_D_AUDIT ((uint16_t)0x0184u)
#define BBC_EXPORT_TAG_D_DELIVERY ((uint16_t)0x0183u)
#define BBC_EXPORT_TAG_D_DEST_PATH ((uint16_t)0x4000u)
#define BBC_EXPORT_TAG_D_ONE_INSTANCE ((uint16_t)0x4002u)
#define BBC_EXPORT_TAG_D_RECORDER ((uint16_t)0x0182u)
#define BBC_EXPORT_TAG_D_SCOPE ((uint16_t)0x0181u)
#define BBC_EXPORT_TAG_D_SCOPES_PATH ((uint16_t)0x4001u)
#define BBC_EXPORT_TAG_D_STREAMS ((uint16_t)0x0180u)
#define BBC_EXPORT_TAG_M_FAMILY ((uint16_t)0x0110u)
#define BBC_EXPORT_TAG_M_HELP ((uint16_t)0x0112u)
#define BBC_EXPORT_TAG_M_LABEL ((uint16_t)0x0114u)
#define BBC_EXPORT_TAG_M_NAME ((uint16_t)0x0111u)
#define BBC_EXPORT_TAG_M_SAMPLE ((uint16_t)0x0113u)
