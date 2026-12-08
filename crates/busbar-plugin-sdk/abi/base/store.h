typedef struct {
    uint8_t namespace[16];
} bbc_store_address_rec;
_Static_assert(sizeof(bbc_store_address_rec) == 16 && _Alignof(bbc_store_address_rec) == 1 && offsetof(bbc_store_address_rec, namespace) == 0, "bbc_store_address_rec");
typedef struct {
    uint8_t dataset[16];
    uint8_t writer[16];
    uint8_t operation[16];
    uint64_t writer_epoch;
    uint64_t execution_epoch;
} bbc_store_attempt_id;
_Static_assert(sizeof(bbc_store_attempt_id) == 64 && _Alignof(bbc_store_attempt_id) == 8 && offsetof(bbc_store_attempt_id, dataset) == 0 && offsetof(bbc_store_attempt_id, writer) == 16 && offsetof(bbc_store_attempt_id, operation) == 32 && offsetof(bbc_store_attempt_id, writer_epoch) == 48 && offsetof(bbc_store_attempt_id, execution_epoch) == 56, "bbc_store_attempt_id");
typedef struct {
    uint32_t flags;
    uint32_t _r;
    uint64_t not_before;
    uint64_t before;
} bbc_store_time_guard;
_Static_assert(sizeof(bbc_store_time_guard) == 24 && _Alignof(bbc_store_time_guard) == 8 && offsetof(bbc_store_time_guard, flags) == 0 && offsetof(bbc_store_time_guard, _r) == 4 && offsetof(bbc_store_time_guard, not_before) == 8 && offsetof(bbc_store_time_guard, before) == 16, "bbc_store_time_guard");
typedef struct {
    bbc_store_attempt_id id;
    uint32_t codec;
    uint32_t slot;
    uint64_t seq;
    bbc_store_time_guard guard;
} bbc_store_cand_head;
_Static_assert(sizeof(bbc_store_cand_head) == 104 && _Alignof(bbc_store_cand_head) == 8 && offsetof(bbc_store_cand_head, id) == 0 && offsetof(bbc_store_cand_head, codec) == 64 && offsetof(bbc_store_cand_head, slot) == 68 && offsetof(bbc_store_cand_head, seq) == 72 && offsetof(bbc_store_cand_head, guard) == 80, "bbc_store_cand_head");
typedef struct {
    uint32_t kind;
    uint32_t _r;
} bbc_store_cell_rec;
_Static_assert(sizeof(bbc_store_cell_rec) == 8 && _Alignof(bbc_store_cell_rec) == 4 && offsetof(bbc_store_cell_rec, kind) == 0 && offsetof(bbc_store_cell_rec, _r) == 4, "bbc_store_cell_rec");
typedef struct {
    uint64_t observed_at;
    uint8_t authority[16];
} bbc_store_clock_rec;
_Static_assert(sizeof(bbc_store_clock_rec) == 24 && _Alignof(bbc_store_clock_rec) == 8 && offsetof(bbc_store_clock_rec, observed_at) == 0 && offsetof(bbc_store_clock_rec, authority) == 8, "bbc_store_clock_rec");
typedef struct {
    uint32_t code;
    uint32_t _r;
    uint64_t observed_at;
    uint8_t authority[16];
} bbc_store_committed;
_Static_assert(sizeof(bbc_store_committed) == 32 && _Alignof(bbc_store_committed) == 8 && offsetof(bbc_store_committed, code) == 0 && offsetof(bbc_store_committed, _r) == 4 && offsetof(bbc_store_committed, observed_at) == 8 && offsetof(bbc_store_committed, authority) == 16, "bbc_store_committed");
typedef struct {
    uint8_t dataset[16];
    uint8_t atomic_domain[16];
    uint8_t clock_authority[16];
    uint32_t physical_version;
    uint32_t durability;
} bbc_store_info_rec;
_Static_assert(sizeof(bbc_store_info_rec) == 56 && _Alignof(bbc_store_info_rec) == 4 && offsetof(bbc_store_info_rec, dataset) == 0 && offsetof(bbc_store_info_rec, atomic_domain) == 16 && offsetof(bbc_store_info_rec, clock_authority) == 32 && offsetof(bbc_store_info_rec, physical_version) == 48 && offsetof(bbc_store_info_rec, durability) == 52, "bbc_store_info_rec");
typedef struct {
    uint8_t namespace[16];
    uint32_t tag;
    uint32_t key_len;
    uint64_t exact_length;
} bbc_store_mutation_rec;
_Static_assert(sizeof(bbc_store_mutation_rec) == 32 && _Alignof(bbc_store_mutation_rec) == 8 && offsetof(bbc_store_mutation_rec, namespace) == 0 && offsetof(bbc_store_mutation_rec, tag) == 16 && offsetof(bbc_store_mutation_rec, key_len) == 20 && offsetof(bbc_store_mutation_rec, exact_length) == 24, "bbc_store_mutation_rec");
typedef struct {
    uint8_t namespace[16];
    uint32_t tag;
    uint32_t key_len;
} bbc_store_predicate_rec;
_Static_assert(sizeof(bbc_store_predicate_rec) == 24 && _Alignof(bbc_store_predicate_rec) == 4 && offsetof(bbc_store_predicate_rec, namespace) == 0 && offsetof(bbc_store_predicate_rec, tag) == 16 && offsetof(bbc_store_predicate_rec, key_len) == 20, "bbc_store_predicate_rec");
typedef struct {
    uint32_t code;
    uint32_t _r;
    uint64_t observed_at;
    uint8_t authority[16];
} bbc_store_read_done;
_Static_assert(sizeof(bbc_store_read_done) == 32 && _Alignof(bbc_store_read_done) == 8 && offsetof(bbc_store_read_done, code) == 0 && offsetof(bbc_store_read_done, _r) == 4 && offsetof(bbc_store_read_done, observed_at) == 8 && offsetof(bbc_store_read_done, authority) == 16, "bbc_store_read_done");
typedef struct {
    uint8_t dataset[16];
    bbc_store_time_guard guard;
} bbc_store_read_head;
_Static_assert(sizeof(bbc_store_read_head) == 40 && _Alignof(bbc_store_read_head) == 8 && offsetof(bbc_store_read_head, dataset) == 0 && offsetof(bbc_store_read_head, guard) == 16, "bbc_store_read_head");
typedef struct {
    uint32_t key_len;
    uint32_t _r;
} bbc_store_row_rec;
_Static_assert(sizeof(bbc_store_row_rec) == 8 && _Alignof(bbc_store_row_rec) == 4 && offsetof(bbc_store_row_rec, key_len) == 0 && offsetof(bbc_store_row_rec, _r) == 4, "bbc_store_row_rec");
typedef struct {
    uint32_t code;
    uint32_t continuation;
    uint64_t generation;
} bbc_store_scan_done;
_Static_assert(sizeof(bbc_store_scan_done) == 16 && _Alignof(bbc_store_scan_done) == 8 && offsetof(bbc_store_scan_done, code) == 0 && offsetof(bbc_store_scan_done, continuation) == 4 && offsetof(bbc_store_scan_done, generation) == 8, "bbc_store_scan_done");
typedef struct {
    uint8_t dataset[16];
    uint8_t namespace[16];
    uint32_t flags;
    uint32_t max_rows;
    uint64_t generation;
    uint64_t max_bytes;
} bbc_store_scan_head;
_Static_assert(sizeof(bbc_store_scan_head) == 56 && _Alignof(bbc_store_scan_head) == 8 && offsetof(bbc_store_scan_head, dataset) == 0 && offsetof(bbc_store_scan_head, namespace) == 16 && offsetof(bbc_store_scan_head, flags) == 32 && offsetof(bbc_store_scan_head, max_rows) == 36 && offsetof(bbc_store_scan_head, generation) == 40 && offsetof(bbc_store_scan_head, max_bytes) == 48, "bbc_store_scan_head");
typedef struct {
    uint32_t found;
    uint32_t _r;
} bbc_store_value_rec;
_Static_assert(sizeof(bbc_store_value_rec) == 8 && _Alignof(bbc_store_value_rec) == 4 && offsetof(bbc_store_value_rec, found) == 0 && offsetof(bbc_store_value_rec, _r) == 4, "bbc_store_value_rec");
#define BBC_STORE_ABI ((uint32_t)3u)
#define BBC_STORE_CALL_00_READ "chain;head=;texts=0;blobs=bytes"
#define BBC_STORE_CALL_01_SCAN "chain;head=;texts=0;blobs=bytes"
#define BBC_STORE_CALL_02_COMMIT "chain;head=;texts=0;blobs=bytes"
#define BBC_STORE_CALL_03_CLOCK "chain;head=;texts=0;blobs=bytes"
#define BBC_STORE_CALL_04_INFO "call;head=;texts=0;blobs="
#define BBC_STORE_CELL_BLOB ((uint32_t)0x4u)
#define BBC_STORE_CELL_INT ((uint32_t)0x1u)
#define BBC_STORE_CELL_NULL ((uint32_t)0x0u)
#define BBC_STORE_CELL_REAL ((uint32_t)0x2u)
#define BBC_STORE_CELL_TEXT ((uint32_t)0x3u)
#define BBC_STORE_CODEC_VERSION ((uint32_t)0x1u)
#define BBC_STORE_COMMIT_APPLIED ((uint32_t)0x1u)
#define BBC_STORE_COMMIT_CAPACITY_REFUSED ((uint32_t)0x7u)
#define BBC_STORE_COMMIT_CONDITION_CONFLICT ((uint32_t)0x2u)
#define BBC_STORE_COMMIT_FENCED ((uint32_t)0x5u)
#define BBC_STORE_COMMIT_OPID_CONFLICT ((uint32_t)0x4u)
#define BBC_STORE_COMMIT_STALE ((uint32_t)0x6u)
#define BBC_STORE_COMMIT_TIME_GUARD_FAILED ((uint32_t)0x3u)
#define BBC_STORE_DUR_EPHEMERAL ((uint32_t)0x1u)
#define BBC_STORE_DUR_LOCAL ((uint32_t)0x2u)
#define BBC_STORE_DUR_QUORUM ((uint32_t)0x3u)
#define BBC_STORE_FB_ATOMIC_COMMIT ((uint64_t)0x4ull)
#define BBC_STORE_FB_EPHEMERAL ((uint64_t)0x2ull)
#define BBC_STORE_F_BLOCKING_FILE ((uint64_t)0x1ull)
#define BBC_STORE_GENERATION_NS {((uint8_t)0x62u), ((uint8_t)0x75u), ((uint8_t)0x73u), ((uint8_t)0x62u), ((uint8_t)0x61u), ((uint8_t)0x72u), ((uint8_t)0x2Eu), ((uint8_t)0x73u), ((uint8_t)0x63u), ((uint8_t)0x61u), ((uint8_t)0x6Eu), ((uint8_t)0x2Eu), ((uint8_t)0x76u), ((uint8_t)0x31u), ((uint8_t)0x0u), ((uint8_t)0x0u)}
#define BBC_STORE_IMPORT_NS {((uint8_t)0x62u), ((uint8_t)0x75u), ((uint8_t)0x73u), ((uint8_t)0x62u), ((uint8_t)0x61u), ((uint8_t)0x72u), ((uint8_t)0x2Eu), ((uint8_t)0x69u), ((uint8_t)0x6Du), ((uint8_t)0x70u), ((uint8_t)0x6Fu), ((uint8_t)0x72u), ((uint8_t)0x74u), ((uint8_t)0x2Eu), ((uint8_t)0x72u), ((uint8_t)0x30u)}
#define BBC_STORE_KIND ((uint32_t)1u)
#define BBC_STORE_MAX_SLOTS ((uint32_t)0x10000u)
#define BBC_STORE_MUTATION_DELETE ((uint32_t)0x2u)
#define BBC_STORE_MUTATION_DELETE_RANGE ((uint32_t)0x3u)
#define BBC_STORE_MUTATION_PUT ((uint32_t)0x1u)
#define BBC_STORE_M_CLOCK ((uint64_t)0x8ull)
#define BBC_STORE_M_COMMIT ((uint64_t)0x4ull)
#define BBC_STORE_M_INFO ((uint64_t)0x10ull)
#define BBC_STORE_M_READ ((uint64_t)0x1ull)
#define BBC_STORE_M_SCAN ((uint64_t)0x2ull)
#define BBC_STORE_PREDICATE_ABSENT ((uint32_t)0x1u)
#define BBC_STORE_PREDICATE_EXACT ((uint32_t)0x2u)
#define BBC_STORE_R0_AUDIT ((uint8_t)0x7u)
#define BBC_STORE_R0_CREDENTIAL ((uint8_t)0x2u)
#define BBC_STORE_R0_DENY ((uint8_t)0x4u)
#define BBC_STORE_R0_HEAD ((uint8_t)0x9u)
#define BBC_STORE_R0_HEADLESS ((uint32_t)0x1u)
#define BBC_STORE_R0_KEY ((uint8_t)0x1u)
#define BBC_STORE_R0_METERING ((uint8_t)0x6u)
#define BBC_STORE_R0_REVISION ((uint8_t)0x3u)
#define BBC_STORE_R0_ROW ((uint8_t)0x8u)
#define BBC_STORE_R0_SUMMARY ((uint8_t)0x0u)
#define BBC_STORE_R0_USAGE ((uint8_t)0x5u)
#define BBC_STORE_READ_TIME_GUARD_FAILED ((uint32_t)0x2u)
#define BBC_STORE_READ_VALUES ((uint32_t)0x1u)
#define BBC_STORE_REQUIRED ((uint64_t)0x1Full)
#define BBC_STORE_RETIRED ""
#define BBC_STORE_SCAN_CONTINUE ((uint32_t)0x2u)
#define BBC_STORE_SCAN_EXHAUSTED ((uint32_t)0x1u)
#define BBC_STORE_SCAN_FLAG_AFTER ((uint32_t)0x1u)
#define BBC_STORE_SCAN_FLAG_ALLOW_CHANGE ((uint32_t)0x4u)
#define BBC_STORE_SCAN_FLAG_GENERATION ((uint32_t)0x2u)
#define BBC_STORE_SCAN_PAGE ((uint32_t)0x1u)
#define BBC_STORE_SCAN_STALE ((uint32_t)0x2u)
#define BBC_STORE_SERVICE_MIGRATE_ADMIT ((uint64_t)0x100000001ull)
#define BBC_STORE_SESSION ((uint32_t)0u)
#define BBC_STORE_SLOT_NS {((uint8_t)0x62u), ((uint8_t)0x75u), ((uint8_t)0x73u), ((uint8_t)0x62u), ((uint8_t)0x61u), ((uint8_t)0x72u), ((uint8_t)0x2Eu), ((uint8_t)0x73u), ((uint8_t)0x6Cu), ((uint8_t)0x6Fu), ((uint8_t)0x74u), ((uint8_t)0x2Eu), ((uint8_t)0x76u), ((uint8_t)0x31u), ((uint8_t)0x0u), ((uint8_t)0x0u)}
#define BBC_STORE_SLOT_SELF_FENCED ((uint32_t)0xFFFFFFFFu)
#define BBC_STORE_STRUCT_ADDRESS_REC "size=16;align=1;namespace:u8[16]@0"
#define BBC_STORE_STRUCT_ATTEMPT_ID "size=64;align=8;dataset:u8[16]@0;writer:u8[16]@16;operation:u8[16]@32;writer_epoch:u64@48;execution_epoch:u64@56"
#define BBC_STORE_STRUCT_CAND_HEAD "size=104;align=8;id:ATTEMPT_ID@0;codec:u32@64;slot:u32@68;seq:u64@72;guard:TIME_GUARD@80"
#define BBC_STORE_STRUCT_CELL_REC "size=8;align=4;kind:u32@0;_r:u32@4"
#define BBC_STORE_STRUCT_CLOCK_REC "size=24;align=8;observed_at:u64@0;authority:u8[16]@8"
#define BBC_STORE_STRUCT_COMMITTED "size=32;align=8;code:u32@0;_r:u32@4;observed_at:u64@8;authority:u8[16]@16"
#define BBC_STORE_STRUCT_INFO_REC "size=56;align=4;dataset:u8[16]@0;atomic_domain:u8[16]@16;clock_authority:u8[16]@32;physical_version:u32@48;durability:u32@52"
#define BBC_STORE_STRUCT_MUTATION_REC "size=32;align=8;namespace:u8[16]@0;tag:u32@16;key_len:u32@20;exact_length:u64@24"
#define BBC_STORE_STRUCT_PREDICATE_REC "size=24;align=4;namespace:u8[16]@0;tag:u32@16;key_len:u32@20"
#define BBC_STORE_STRUCT_READ_DONE "size=32;align=8;code:u32@0;_r:u32@4;observed_at:u64@8;authority:u8[16]@16"
#define BBC_STORE_STRUCT_READ_HEAD "size=40;align=8;dataset:u8[16]@0;guard:TIME_GUARD@16"
#define BBC_STORE_STRUCT_ROW_REC "size=8;align=4;key_len:u32@0;_r:u32@4"
#define BBC_STORE_STRUCT_SCAN_DONE "size=16;align=8;code:u32@0;continuation:u32@4;generation:u64@8"
#define BBC_STORE_STRUCT_SCAN_HEAD "size=56;align=8;dataset:u8[16]@0;namespace:u8[16]@16;flags:u32@32;max_rows:u32@36;generation:u64@40;max_bytes:u64@48"
#define BBC_STORE_STRUCT_TIME_GUARD "size=24;align=8;flags:u32@0;_r:u32@4;not_before:u64@8;before:u64@16"
#define BBC_STORE_STRUCT_VALUE_REC "size=8;align=4;found:u32@0;_r:u32@4"
#define BBC_STORE_TAG_ADDRESS ((uint16_t)0x0101u)
#define BBC_STORE_TAG_CAND_HEAD ((uint16_t)0x0105u)
#define BBC_STORE_TAG_CELL ((uint16_t)0x0123u)
#define BBC_STORE_TAG_CLOCK ((uint16_t)0x0116u)
#define BBC_STORE_TAG_COMMITTED ((uint16_t)0x0115u)
#define BBC_STORE_TAG_FENCE ((uint16_t)0x0109u)
#define BBC_STORE_TAG_INFO ((uint16_t)0x0117u)
#define BBC_STORE_TAG_MUTATION ((uint16_t)0x0107u)
#define BBC_STORE_TAG_NEXT ((uint16_t)0x0114u)
#define BBC_STORE_TAG_PREDICATE ((uint16_t)0x0106u)
#define BBC_STORE_TAG_READ_DONE ((uint16_t)0x0110u)
#define BBC_STORE_TAG_READ_HEAD ((uint16_t)0x0100u)
#define BBC_STORE_TAG_RESULT ((uint16_t)0x0108u)
#define BBC_STORE_TAG_ROW ((uint16_t)0x0113u)
#define BBC_STORE_TAG_SCAN_AFTER ((uint16_t)0x0104u)
#define BBC_STORE_TAG_SCAN_DONE ((uint16_t)0x0112u)
#define BBC_STORE_TAG_SCAN_HEAD ((uint16_t)0x0102u)
#define BBC_STORE_TAG_SCAN_PREFIX ((uint16_t)0x0103u)
#define BBC_STORE_TAG_VALUE ((uint16_t)0x0111u)
#define BBC_STORE_TIME_BEFORE ((uint32_t)0x2u)
#define BBC_STORE_TIME_NOT_BEFORE ((uint32_t)0x1u)
