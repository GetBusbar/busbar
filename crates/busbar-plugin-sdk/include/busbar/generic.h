typedef struct {
    uint32_t off;
    uint32_t len;
} bbc_generic_span;
_Static_assert(sizeof(bbc_generic_span) == 8 && _Alignof(bbc_generic_span) == 4 && offsetof(bbc_generic_span, off) == 0 && offsetof(bbc_generic_span, len) == 4, "bbc_generic_span");
typedef struct {
    uint16_t version;
    uint16_t op;
    uint32_t flags;
    uint16_t status;
    uint16_t method_id;
    uint16_t n_pairs;
    uint16_t n_facts;
    uint16_t n_usage;
    uint16_t n_parts;
    uint16_t n_ext;
    uint16_t _r0;
    uint64_t taken;
    uint64_t wake_at;
    uint64_t stream;
    bbc_generic_span path;
    bbc_generic_span body;
    uint32_t lists_at;
    uint32_t arena_at;
    uint32_t text_len;
    uint32_t secret_at;
    uint32_t arena_len;
    uint32_t ext_at;
} bbc_generic_answer_slab;
_Static_assert(sizeof(bbc_generic_answer_slab) == 88 && _Alignof(bbc_generic_answer_slab) == 8 && offsetof(bbc_generic_answer_slab, version) == 0 && offsetof(bbc_generic_answer_slab, op) == 2 && offsetof(bbc_generic_answer_slab, flags) == 4 && offsetof(bbc_generic_answer_slab, status) == 8 && offsetof(bbc_generic_answer_slab, method_id) == 10 && offsetof(bbc_generic_answer_slab, n_pairs) == 12 && offsetof(bbc_generic_answer_slab, n_facts) == 14 && offsetof(bbc_generic_answer_slab, n_usage) == 16 && offsetof(bbc_generic_answer_slab, n_parts) == 18 && offsetof(bbc_generic_answer_slab, n_ext) == 20 && offsetof(bbc_generic_answer_slab, _r0) == 22 && offsetof(bbc_generic_answer_slab, taken) == 24 && offsetof(bbc_generic_answer_slab, wake_at) == 32 && offsetof(bbc_generic_answer_slab, stream) == 40 && offsetof(bbc_generic_answer_slab, path) == 48 && offsetof(bbc_generic_answer_slab, body) == 56 && offsetof(bbc_generic_answer_slab, lists_at) == 64 && offsetof(bbc_generic_answer_slab, arena_at) == 68 && offsetof(bbc_generic_answer_slab, text_len) == 72 && offsetof(bbc_generic_answer_slab, secret_at) == 76 && offsetof(bbc_generic_answer_slab, arena_len) == 80 && offsetof(bbc_generic_answer_slab, ext_at) == 84, "bbc_generic_answer_slab");
typedef struct {
    uint32_t kind;
    uint32_t _r;
} bbc_generic_boot_line_rec;
_Static_assert(sizeof(bbc_generic_boot_line_rec) == 8 && _Alignof(bbc_generic_boot_line_rec) == 4 && offsetof(bbc_generic_boot_line_rec, kind) == 0 && offsetof(bbc_generic_boot_line_rec, _r) == 4, "bbc_generic_boot_line_rec");
typedef struct {
    uint64_t method;
    uint64_t micros;
} bbc_generic_ceiling_rec;
_Static_assert(sizeof(bbc_generic_ceiling_rec) == 16 && _Alignof(bbc_generic_ceiling_rec) == 8 && offsetof(bbc_generic_ceiling_rec, method) == 0 && offsetof(bbc_generic_ceiling_rec, micros) == 8, "bbc_generic_ceiling_rec");
typedef struct {
    uint32_t section;
    uint32_t name_len;
} bbc_generic_core_cfg_rec;
_Static_assert(sizeof(bbc_generic_core_cfg_rec) == 8 && _Alignof(bbc_generic_core_cfg_rec) == 4 && offsetof(bbc_generic_core_cfg_rec, section) == 0 && offsetof(bbc_generic_core_cfg_rec, name_len) == 4, "bbc_generic_core_cfg_rec");
typedef struct {
    uint32_t state;
    uint32_t more;
    uint64_t active;
} bbc_generic_dir_facts;
_Static_assert(sizeof(bbc_generic_dir_facts) == 16 && _Alignof(bbc_generic_dir_facts) == 8 && offsetof(bbc_generic_dir_facts, state) == 0 && offsetof(bbc_generic_dir_facts, more) == 4 && offsetof(bbc_generic_dir_facts, active) == 8, "bbc_generic_dir_facts");
typedef struct {
    uint64_t deadline_ms;
} bbc_generic_drain_head;
_Static_assert(sizeof(bbc_generic_drain_head) == 8 && _Alignof(bbc_generic_drain_head) == 8 && offsetof(bbc_generic_drain_head, deadline_ms) == 0, "bbc_generic_drain_head");
typedef struct {
    uint32_t purpose;
    uint32_t _r;
} bbc_generic_endpoint_path_rec;
_Static_assert(sizeof(bbc_generic_endpoint_path_rec) == 8 && _Alignof(bbc_generic_endpoint_path_rec) == 4 && offsetof(bbc_generic_endpoint_path_rec, purpose) == 0 && offsetof(bbc_generic_endpoint_path_rec, _r) == 4, "bbc_generic_endpoint_path_rec");
typedef struct {
    uint32_t op;
    uint32_t flags;
} bbc_generic_endpoint_rec;
_Static_assert(sizeof(bbc_generic_endpoint_rec) == 8 && _Alignof(bbc_generic_endpoint_rec) == 4 && offsetof(bbc_generic_endpoint_rec, op) == 0 && offsetof(bbc_generic_endpoint_rec, flags) == 4, "bbc_generic_endpoint_rec");
typedef struct {
    uint16_t major;
    uint16_t minor;
    uint16_t patch;
    uint16_t _reserved;
} bbc_generic_engine_version;
_Static_assert(sizeof(bbc_generic_engine_version) == 8 && _Alignof(bbc_generic_engine_version) == 2 && offsetof(bbc_generic_engine_version, major) == 0 && offsetof(bbc_generic_engine_version, minor) == 2 && offsetof(bbc_generic_engine_version, patch) == 4 && offsetof(bbc_generic_engine_version, _reserved) == 6, "bbc_generic_engine_version");
typedef struct {
    uint32_t key;
    uint32_t _r;
    uint64_t value;
} bbc_generic_fact_rec;
_Static_assert(sizeof(bbc_generic_fact_rec) == 16 && _Alignof(bbc_generic_fact_rec) == 8 && offsetof(bbc_generic_fact_rec, key) == 0 && offsetof(bbc_generic_fact_rec, _r) == 4 && offsetof(bbc_generic_fact_rec, value) == 8, "bbc_generic_fact_rec");
typedef struct {
    uint32_t key;
    uint32_t kind;
    uint64_t value;
} bbc_generic_fact_slot;
_Static_assert(sizeof(bbc_generic_fact_slot) == 16 && _Alignof(bbc_generic_fact_slot) == 8 && offsetof(bbc_generic_fact_slot, key) == 0 && offsetof(bbc_generic_fact_slot, kind) == 4 && offsetof(bbc_generic_fact_slot, value) == 8, "bbc_generic_fact_slot");
typedef struct {
    uint32_t key;
    uint32_t _r;
} bbc_generic_fact_text_rec;
_Static_assert(sizeof(bbc_generic_fact_text_rec) == 8 && _Alignof(bbc_generic_fact_text_rec) == 4 && offsetof(bbc_generic_fact_text_rec, key) == 0 && offsetof(bbc_generic_fact_text_rec, _r) == 4, "bbc_generic_fact_text_rec");
typedef struct {
    uint32_t status;
    uint32_t code;
} bbc_generic_fail_rec;
_Static_assert(sizeof(bbc_generic_fail_rec) == 8 && _Alignof(bbc_generic_fail_rec) == 4 && offsetof(bbc_generic_fail_rec, status) == 0 && offsetof(bbc_generic_fail_rec, code) == 4, "bbc_generic_fail_rec");
typedef struct {
    uint32_t settings;
    uint32_t settings_oldest;
    uint32_t data;
    uint32_t data_oldest;
    uint32_t flags;
    uint32_t _r;
} bbc_generic_formats_rec;
_Static_assert(sizeof(bbc_generic_formats_rec) == 24 && _Alignof(bbc_generic_formats_rec) == 4 && offsetof(bbc_generic_formats_rec, settings) == 0 && offsetof(bbc_generic_formats_rec, settings_oldest) == 4 && offsetof(bbc_generic_formats_rec, data) == 8 && offsetof(bbc_generic_formats_rec, data_oldest) == 12 && offsetof(bbc_generic_formats_rec, flags) == 16 && offsetof(bbc_generic_formats_rec, _r) == 20, "bbc_generic_formats_rec");
typedef struct {
    uint32_t state;
    uint32_t _r;
} bbc_generic_health_rec;
_Static_assert(sizeof(bbc_generic_health_rec) == 8 && _Alignof(bbc_generic_health_rec) == 4 && offsetof(bbc_generic_health_rec, state) == 0 && offsetof(bbc_generic_health_rec, _r) == 4, "bbc_generic_health_rec");
typedef struct {
    uint64_t inst;
} bbc_generic_instance_rec;
_Static_assert(sizeof(bbc_generic_instance_rec) == 8 && _Alignof(bbc_generic_instance_rec) == 8 && offsetof(bbc_generic_instance_rec, inst) == 0, "bbc_generic_instance_rec");
typedef struct {
    uint64_t total_micros;
} bbc_generic_ledger_rec;
_Static_assert(sizeof(bbc_generic_ledger_rec) == 8 && _Alignof(bbc_generic_ledger_rec) == 8 && offsetof(bbc_generic_ledger_rec, total_micros) == 0, "bbc_generic_ledger_rec");
typedef struct {
    uint64_t mask;
} bbc_generic_mask_rec;
_Static_assert(sizeof(bbc_generic_mask_rec) == 8 && _Alignof(bbc_generic_mask_rec) == 8 && offsetof(bbc_generic_mask_rec, mask) == 0, "bbc_generic_mask_rec");
typedef struct {
    uint32_t id;
    uint32_t kind;
} bbc_generic_metric_decl;
_Static_assert(sizeof(bbc_generic_metric_decl) == 8 && _Alignof(bbc_generic_metric_decl) == 4 && offsetof(bbc_generic_metric_decl, id) == 0 && offsetof(bbc_generic_metric_decl, kind) == 4, "bbc_generic_metric_decl");
typedef struct {
    uint32_t id;
    uint32_t op;
    double value;
} bbc_generic_metric_obs;
_Static_assert(sizeof(bbc_generic_metric_obs) == 16 && _Alignof(bbc_generic_metric_obs) == 8 && offsetof(bbc_generic_metric_obs, id) == 0 && offsetof(bbc_generic_metric_obs, op) == 4 && offsetof(bbc_generic_metric_obs, value) == 8, "bbc_generic_metric_obs");
typedef struct {
    uint32_t op;
    uint32_t flags;
    uint64_t a;
    uint64_t b;
    uint32_t secret;
    uint32_t trust;
    uint32_t lens[4];
} bbc_generic_need_rec;
_Static_assert(sizeof(bbc_generic_need_rec) == 48 && _Alignof(bbc_generic_need_rec) == 8 && offsetof(bbc_generic_need_rec, op) == 0 && offsetof(bbc_generic_need_rec, flags) == 4 && offsetof(bbc_generic_need_rec, a) == 8 && offsetof(bbc_generic_need_rec, b) == 16 && offsetof(bbc_generic_need_rec, secret) == 24 && offsetof(bbc_generic_need_rec, trust) == 28 && offsetof(bbc_generic_need_rec, lens) == 32, "bbc_generic_need_rec");
typedef struct {
    uint32_t op;
    uint32_t status;
    uint64_t a;
    uint64_t b;
    uint32_t lens[2];
    uint64_t _r;
} bbc_generic_need_res_rec;
_Static_assert(sizeof(bbc_generic_need_res_rec) == 40 && _Alignof(bbc_generic_need_res_rec) == 8 && offsetof(bbc_generic_need_res_rec, op) == 0 && offsetof(bbc_generic_need_res_rec, status) == 4 && offsetof(bbc_generic_need_res_rec, a) == 8 && offsetof(bbc_generic_need_res_rec, b) == 16 && offsetof(bbc_generic_need_res_rec, lens) == 24 && offsetof(bbc_generic_need_res_rec, _r) == 32, "bbc_generic_need_res_rec");
typedef struct {
    uint32_t name_len;
    uint32_t _r;
} bbc_generic_pair_rec;
_Static_assert(sizeof(bbc_generic_pair_rec) == 8 && _Alignof(bbc_generic_pair_rec) == 4 && offsetof(bbc_generic_pair_rec, name_len) == 0 && offsetof(bbc_generic_pair_rec, _r) == 4, "bbc_generic_pair_rec");
typedef struct {
    bbc_generic_span name;
    bbc_generic_span value;
    uint16_t known_id;
    uint16_t flags;
} bbc_generic_pair_slot;
_Static_assert(sizeof(bbc_generic_pair_slot) == 20 && _Alignof(bbc_generic_pair_slot) == 4 && offsetof(bbc_generic_pair_slot, name) == 0 && offsetof(bbc_generic_pair_slot, value) == 8 && offsetof(bbc_generic_pair_slot, known_id) == 16 && offsetof(bbc_generic_pair_slot, flags) == 18, "bbc_generic_pair_slot");
typedef struct {
    bbc_generic_span bytes;
    uint64_t stream;
    uint32_t cls;
    uint32_t flags;
} bbc_generic_part_slot;
_Static_assert(sizeof(bbc_generic_part_slot) == 24 && _Alignof(bbc_generic_part_slot) == 8 && offsetof(bbc_generic_part_slot, bytes) == 0 && offsetof(bbc_generic_part_slot, stream) == 8 && offsetof(bbc_generic_part_slot, cls) == 16 && offsetof(bbc_generic_part_slot, flags) == 20, "bbc_generic_part_slot");
typedef struct {
    uint32_t flags;
    uint32_t _r;
} bbc_generic_rec_del_rec;
_Static_assert(sizeof(bbc_generic_rec_del_rec) == 8 && _Alignof(bbc_generic_rec_del_rec) == 4 && offsetof(bbc_generic_rec_del_rec, flags) == 0 && offsetof(bbc_generic_rec_del_rec, _r) == 4, "bbc_generic_rec_del_rec");
typedef struct {
    uint16_t tag;
    uint16_t _r;
    uint32_t len;
} bbc_generic_rec_head;
_Static_assert(sizeof(bbc_generic_rec_head) == 8 && _Alignof(bbc_generic_rec_head) == 4 && offsetof(bbc_generic_rec_head, tag) == 0 && offsetof(bbc_generic_rec_head, _r) == 2 && offsetof(bbc_generic_rec_head, len) == 4, "bbc_generic_rec_head");
typedef struct {
    uint32_t flags;
    uint32_t key_len;
} bbc_generic_rec_pred_rec;
_Static_assert(sizeof(bbc_generic_rec_pred_rec) == 8 && _Alignof(bbc_generic_rec_pred_rec) == 4 && offsetof(bbc_generic_rec_pred_rec, flags) == 0 && offsetof(bbc_generic_rec_pred_rec, key_len) == 4, "bbc_generic_rec_pred_rec");
typedef struct {
    uint32_t flags;
    uint32_t key_len;
    uint64_t ttl_s;
} bbc_generic_rec_put_rec;
_Static_assert(sizeof(bbc_generic_rec_put_rec) == 16 && _Alignof(bbc_generic_rec_put_rec) == 8 && offsetof(bbc_generic_rec_put_rec, flags) == 0 && offsetof(bbc_generic_rec_put_rec, key_len) == 4 && offsetof(bbc_generic_rec_put_rec, ttl_s) == 8, "bbc_generic_rec_put_rec");
typedef struct {
    uint8_t magic[16];
    uint32_t format;
    uint32_t size;
    uint32_t kind;
    uint32_t kind_abi;
    uint32_t core_abi;
    uint32_t flags;
    uint64_t layout;
    uint64_t core_layout;
    uint32_t kind_minor;
    uint32_t core_minor;
    uint32_t kind_revision;
    uint8_t _reserved2[4];
    bbc_generic_engine_version engine_min;
    bbc_generic_engine_version engine_max;
    uint8_t name[64];
    uint8_t version[32];
    uint8_t target[32];
    uint8_t build_id[32];
    uint8_t crypto[8];
    uint8_t _reserved[16];
} bbc_generic_stamp;
_Static_assert(sizeof(bbc_generic_stamp) == 272 && _Alignof(bbc_generic_stamp) == 8 && offsetof(bbc_generic_stamp, magic) == 0 && offsetof(bbc_generic_stamp, format) == 16 && offsetof(bbc_generic_stamp, size) == 20 && offsetof(bbc_generic_stamp, kind) == 24 && offsetof(bbc_generic_stamp, kind_abi) == 28 && offsetof(bbc_generic_stamp, core_abi) == 32 && offsetof(bbc_generic_stamp, flags) == 36 && offsetof(bbc_generic_stamp, layout) == 40 && offsetof(bbc_generic_stamp, core_layout) == 48 && offsetof(bbc_generic_stamp, kind_minor) == 56 && offsetof(bbc_generic_stamp, core_minor) == 60 && offsetof(bbc_generic_stamp, kind_revision) == 64 && offsetof(bbc_generic_stamp, _reserved2) == 68 && offsetof(bbc_generic_stamp, engine_min) == 72 && offsetof(bbc_generic_stamp, engine_max) == 80 && offsetof(bbc_generic_stamp, name) == 88 && offsetof(bbc_generic_stamp, version) == 152 && offsetof(bbc_generic_stamp, target) == 184 && offsetof(bbc_generic_stamp, build_id) == 216 && offsetof(bbc_generic_stamp, crypto) == 248 && offsetof(bbc_generic_stamp, _reserved) == 256, "bbc_generic_stamp");
typedef struct {
    uint64_t token;
} bbc_generic_token_rec;
_Static_assert(sizeof(bbc_generic_token_rec) == 8 && _Alignof(bbc_generic_token_rec) == 8 && offsetof(bbc_generic_token_rec, token) == 0, "bbc_generic_token_rec");
typedef struct {
    uint32_t value;
    uint32_t _r;
} bbc_generic_u32_rec;
_Static_assert(sizeof(bbc_generic_u32_rec) == 8 && _Alignof(bbc_generic_u32_rec) == 4 && offsetof(bbc_generic_u32_rec, value) == 0 && offsetof(bbc_generic_u32_rec, _r) == 4, "bbc_generic_u32_rec");
typedef struct {
    uint64_t value;
} bbc_generic_u64_rec;
_Static_assert(sizeof(bbc_generic_u64_rec) == 8 && _Alignof(bbc_generic_u64_rec) == 8 && offsetof(bbc_generic_u64_rec, value) == 0, "bbc_generic_u64_rec");
typedef struct {
    bbc_generic_span name;
    uint64_t micros;
} bbc_generic_usage_slot;
_Static_assert(sizeof(bbc_generic_usage_slot) == 16 && _Alignof(bbc_generic_usage_slot) == 8 && offsetof(bbc_generic_usage_slot, name) == 0 && offsetof(bbc_generic_usage_slot, micros) == 8, "bbc_generic_usage_slot");
#define BBC_GENERIC_ALG_AEAD_OPEN ((uint32_t)0x61u)
#define BBC_GENERIC_ALG_AEAD_SEAL ((uint32_t)0x60u)
#define BBC_GENERIC_ALG_AEAD_SEAL_EXPLICIT ((uint32_t)0x62u)
#define BBC_GENERIC_ALG_AES_CBC_DECRYPT ((uint32_t)0x65u)
#define BBC_GENERIC_ALG_AES_CBC_ENCRYPT ((uint32_t)0x64u)
#define BBC_GENERIC_ALG_AES_CTR ((uint32_t)0x63u)
#define BBC_GENERIC_ALG_DIGEST_ABORT ((uint32_t)0x83u)
#define BBC_GENERIC_ALG_DIGEST_FINISH ((uint32_t)0x82u)
#define BBC_GENERIC_ALG_DIGEST_START ((uint32_t)0x80u)
#define BBC_GENERIC_ALG_DIGEST_UPDATE ((uint32_t)0x81u)
#define BBC_GENERIC_ALG_HMAC_SHA1 ((uint32_t)0x13u)
#define BBC_GENERIC_ALG_HMAC_SHA256 ((uint32_t)0x10u)
#define BBC_GENERIC_ALG_HMAC_SHA384 ((uint32_t)0x11u)
#define BBC_GENERIC_ALG_HMAC_SHA512 ((uint32_t)0x12u)
#define BBC_GENERIC_ALG_MD5 ((uint32_t)0x5u)
#define BBC_GENERIC_ALG_PBKDF2_HMAC_SHA256 ((uint32_t)0x20u)
#define BBC_GENERIC_ALG_PBKDF2_HMAC_SHA512 ((uint32_t)0x21u)
#define BBC_GENERIC_ALG_RSA_OAEP_SHA1_ENCRYPT ((uint32_t)0x70u)
#define BBC_GENERIC_ALG_SHA1 ((uint32_t)0x4u)
#define BBC_GENERIC_ALG_SHA256 ((uint32_t)0x1u)
#define BBC_GENERIC_ALG_SHA384 ((uint32_t)0x2u)
#define BBC_GENERIC_ALG_SHA512 ((uint32_t)0x3u)
#define BBC_GENERIC_ALG_SIGN_ED25519 ((uint32_t)0x52u)
#define BBC_GENERIC_ALG_SIGN_ES256 ((uint32_t)0x51u)
#define BBC_GENERIC_ALG_SIGN_RS256 ((uint32_t)0x50u)
#define BBC_GENERIC_ALG_VERIFY_ED25519 ((uint32_t)0x38u)
#define BBC_GENERIC_ALG_VERIFY_ES256 ((uint32_t)0x36u)
#define BBC_GENERIC_ALG_VERIFY_ES384 ((uint32_t)0x37u)
#define BBC_GENERIC_ALG_VERIFY_PS256 ((uint32_t)0x33u)
#define BBC_GENERIC_ALG_VERIFY_PS384 ((uint32_t)0x34u)
#define BBC_GENERIC_ALG_VERIFY_PS512 ((uint32_t)0x35u)
#define BBC_GENERIC_ALG_VERIFY_RS256 ((uint32_t)0x30u)
#define BBC_GENERIC_ALG_VERIFY_RS384 ((uint32_t)0x31u)
#define BBC_GENERIC_ALG_VERIFY_RS512 ((uint32_t)0x32u)
#define BBC_GENERIC_BOOT_LINE_INFO ((uint32_t)0x2u)
#define BBC_GENERIC_BOOT_LINE_STDERR ((uint32_t)0x1u)
#define BBC_GENERIC_CEIL_OPEN ((uint64_t)0x200000000000000ull)
#define BBC_GENERIC_COMMIT_APPLIED ((uint32_t)0x1u)
#define BBC_GENERIC_COMMIT_CONFLICT ((uint32_t)0x2u)
#define BBC_GENERIC_COMMIT_MAX_OPS ((uint32_t)0x40u)
#define BBC_GENERIC_COMMIT_PRED_ABSENT ((uint32_t)0x1u)
#define BBC_GENERIC_COMMIT_PRED_EQUALS ((uint32_t)0x3u)
#define BBC_GENERIC_COMMIT_PRED_MASK ((uint32_t)0xFu)
#define BBC_GENERIC_COMMIT_PRED_PRESENT ((uint32_t)0x2u)
#define BBC_GENERIC_COMMIT_REC_CALLER ((uint32_t)0x100u)
#define BBC_GENERIC_CORE ((uint32_t)0x2u)
#define BBC_GENERIC_CORE_CFG_LIFT ((uint32_t)0x7u)
#define BBC_GENERIC_CORE_CFG_LIMITS ((uint32_t)0x4u)
#define BBC_GENERIC_CORE_CFG_ROUTE_MEDIA ((uint32_t)0x3u)
#define BBC_GENERIC_CORE_CFG_TRUST_APPROVAL ((uint32_t)0x2u)
#define BBC_GENERIC_CORE_CFG_UPSTREAM ((uint32_t)0x1u)
#define BBC_GENERIC_CORE_MINOR ((uint32_t)0x3u)
#define BBC_GENERIC_CORE_SERVICE_HMAC_PARTS ((uint64_t)0x1ull)
#define BBC_GENERIC_CORE_SERVICE_HMAC_PARTS_MAX ((size_t)0x8ull)
#define BBC_GENERIC_CREDENTIAL_MINT ((uint32_t)0x1u)
#define BBC_GENERIC_CREDENTIAL_REVOKE ((uint32_t)0x2u)
#define BBC_GENERIC_CRYPTO_STATUS_BAD ((uint32_t)0x1u)
#define BBC_GENERIC_CRYPTO_STATUS_INVALID ((uint32_t)0x2u)
#define BBC_GENERIC_CRYPTO_STATUS_LIMIT ((uint32_t)0x4u)
#define BBC_GENERIC_CRYPTO_STATUS_OK ((uint32_t)0x0u)
#define BBC_GENERIC_CRYPTO_STATUS_RNG ((uint32_t)0x5u)
#define BBC_GENERIC_CRYPTO_STATUS_UNAVAILABLE ((uint32_t)0x3u)
#define BBC_GENERIC_DEST_SCHEMA "{\"type\":\"object\",\"required\":[\"$dest\"],\"properties\":{\"$dest\":{\"type\":\"integer\",\"minimum\":1,\"maximum\":65535}},\"additionalProperties\":false}"
#define BBC_GENERIC_DIGEST_STREAM_MAX_OPEN ((uint32_t)0x10000u)
#define BBC_GENERIC_DIR_APPLY ((uint32_t)0x6u)
#define BBC_GENERIC_DIR_APPLY_DOCUMENT ((uint32_t)0x1u)
#define BBC_GENERIC_DIR_APPLY_INDEXES ((uint32_t)0x2u)
#define BBC_GENERIC_DIR_APPLY_REPLACE_MEMBERS ((uint32_t)0x8u)
#define BBC_GENERIC_DIR_APPLY_SHIFT ((uint32_t)0x8u)
#define BBC_GENERIC_DIR_APPLY_STATE ((uint32_t)0x4u)
#define BBC_GENERIC_DIR_CONFLICT ((uint32_t)0x2u)
#define BBC_GENERIC_DIR_COUNT ((uint32_t)0x4u)
#define BBC_GENERIC_DIR_CREATE ((uint32_t)0x5u)
#define BBC_GENERIC_DIR_DELETE ((uint32_t)0x7u)
#define BBC_GENERIC_DIR_DM_ADD ((uint16_t)0x0072u)
#define BBC_GENERIC_DIR_DM_REMOVE ((uint16_t)0x0073u)
#define BBC_GENERIC_DIR_DM_REPLACE ((uint16_t)0x0074u)
#define BBC_GENERIC_DIR_DOC ((uint16_t)0x0071u)
#define BBC_GENERIC_DIR_GET ((uint32_t)0x1u)
#define BBC_GENERIC_DIR_GROUP ((uint32_t)0x2u)
#define BBC_GENERIC_DIR_GUARD ((uint32_t)0x6u)
#define BBC_GENERIC_DIR_ID ((uint16_t)0x0070u)
#define BBC_GENERIC_DIR_INVALID ((uint32_t)0x5u)
#define BBC_GENERIC_DIR_KIND_SHIFT ((uint32_t)0x4u)
#define BBC_GENERIC_DIR_LOOKUP ((uint32_t)0x2u)
#define BBC_GENERIC_DIR_MAX_DOCUMENT ((uint32_t)0x10000u)
#define BBC_GENERIC_DIR_MAX_ID ((uint32_t)0x40u)
#define BBC_GENERIC_DIR_MAX_INDEXES ((uint32_t)0x4u)
#define BBC_GENERIC_DIR_MAX_MEMBERS_PER_APPLY ((uint32_t)0x2710u)
#define BBC_GENERIC_DIR_MAX_SCAN ((uint32_t)0x1F4u)
#define BBC_GENERIC_DIR_MEMBER ((uint32_t)0x3u)
#define BBC_GENERIC_DIR_NOT_FOUND ((uint32_t)0x1u)
#define BBC_GENERIC_DIR_OK ((uint32_t)0x0u)
#define BBC_GENERIC_DIR_OP_MASK ((uint32_t)0xFu)
#define BBC_GENERIC_DIR_PRECONDITION ((uint32_t)0x3u)
#define BBC_GENERIC_DIR_PULL ((uint32_t)0x10000u)
#define BBC_GENERIC_DIR_SCAN ((uint32_t)0x3u)
#define BBC_GENERIC_DIR_STATE_ACTIVE ((uint32_t)0x1u)
#define BBC_GENERIC_DIR_STATE_INACTIVE ((uint32_t)0x2u)
#define BBC_GENERIC_DIR_STATE_SHIFT ((uint32_t)0xCu)
#define BBC_GENERIC_DIR_SUBJECT ((uint32_t)0x1u)
#define BBC_GENERIC_DIR_TOO_MANY ((uint32_t)0x4u)
#define BBC_GENERIC_EGRESS_DEFAULT ((uint32_t)0x0u)
#define BBC_GENERIC_EGRESS_LOOPBACK_ALLOWED ((uint32_t)0x4u)
#define BBC_GENERIC_EGRESS_OPEN_WEB ((uint32_t)0x3u)
#define BBC_GENERIC_EGRESS_OPERATOR_INFRASTRUCTURE ((uint32_t)0x2u)
#define BBC_GENERIC_EGRESS_PROVIDER ((uint32_t)0x1u)
#define BBC_GENERIC_ENDPOINT_PATH_MAX ((size_t)0x10ull)
#define BBC_GENERIC_ENDPOINT_PURPOSE_BROWSER_REDIRECT ((uint32_t)0x2u)
#define BBC_GENERIC_ENDPOINT_PURPOSE_FETCH ((uint32_t)0x1u)
#define BBC_GENERIC_ENGINE_ANY_MAX {((uint16_t)0xFFFFu), ((uint16_t)0xFFFFu), ((uint16_t)0xFFFFu), ((uint16_t)0x0000u)}
#define BBC_GENERIC_ENGINE_ANY_MIN {((uint16_t)0x0000u), ((uint16_t)0x0000u), ((uint16_t)0x0000u), ((uint16_t)0x0000u)}
#define BBC_GENERIC_FMT_CHECK_SETTLES ((uint32_t)0x2u)
#define BBC_GENERIC_FMT_KNOWN ((uint32_t)0x6u)
#define BBC_GENERIC_FMT_NARRATES ((uint32_t)0x4u)
#define BBC_GENERIC_HEALTH_DEGRADED ((uint32_t)0x1u)
#define BBC_GENERIC_HEALTH_DOWN ((uint32_t)0x2u)
#define BBC_GENERIC_HEALTH_OK ((uint32_t)0x0u)
#define BBC_GENERIC_HEALTH_REASON_MAX ((size_t)0x100ull)
#define BBC_GENERIC_KEY_FORM_EC_POINT ((uint32_t)0x3u)
#define BBC_GENERIC_KEY_FORM_PKCS8 ((uint32_t)0x4u)
#define BBC_GENERIC_KEY_FORM_RAW ((uint32_t)0x0u)
#define BBC_GENERIC_KEY_FORM_RSA_COMPONENTS ((uint32_t)0x2u)
#define BBC_GENERIC_KEY_FORM_RSA_PKCS1_DER ((uint32_t)0x5u)
#define BBC_GENERIC_KEY_FORM_SPKI_DER ((uint32_t)0x1u)
#define BBC_GENERIC_KIND_CODE_AUTH ((uint32_t)0x3u)
#define BBC_GENERIC_KIND_CODE_EXPORT ((uint32_t)0x5u)
#define BBC_GENERIC_KIND_CODE_HOOK ((uint32_t)0x4u)
#define BBC_GENERIC_KIND_CODE_PLANE ((uint32_t)0x6u)
#define BBC_GENERIC_KIND_CODE_SECRET ((uint32_t)0x2u)
#define BBC_GENERIC_KIND_CODE_STORE ((uint32_t)0x1u)
#define BBC_GENERIC_KIND_CODE_TRANSPORT ((uint32_t)0x7u)
#define BBC_GENERIC_LEDGER_LU_TRUNCATED ((uint8_t)0x2u)
#define BBC_GENERIC_LEDGER_LU_UNREADABLE ((uint8_t)0x1u)
#define BBC_GENERIC_LEDGER_MICROS ((uint64_t)0xF4240ull)
#define BBC_GENERIC_LEDGER_SUMS_MAX ((size_t)0x10ull)
#define BBC_GENERIC_LEDGER_THINGS_MAX ((size_t)0x40ull)
#define BBC_GENERIC_LEDGER_THING_MAX ((size_t)0x40ull)
#define BBC_GENERIC_LEVEL_DEBUG ((uint32_t)0x4u)
#define BBC_GENERIC_LEVEL_ERROR ((uint32_t)0x1u)
#define BBC_GENERIC_LEVEL_INFO ((uint32_t)0x3u)
#define BBC_GENERIC_LEVEL_TRACE ((uint32_t)0x5u)
#define BBC_GENERIC_LEVEL_WARN ((uint32_t)0x2u)
#define BBC_GENERIC_METRIC_MX_ADD ((uint32_t)0x1u)
#define BBC_GENERIC_METRIC_MX_COUNTER ((uint32_t)0x1u)
#define BBC_GENERIC_METRIC_MX_GAUGE ((uint32_t)0x2u)
#define BBC_GENERIC_METRIC_MX_OBSERVE ((uint32_t)0x3u)
#define BBC_GENERIC_METRIC_MX_SET ((uint32_t)0x2u)
#define BBC_GENERIC_METRIC_MX_SUMMARY ((uint32_t)0x3u)
#define BBC_GENERIC_NEED_FLAG_EGRESS_MASK ((uint32_t)0xF0000u)
#define BBC_GENERIC_NEED_FLAG_EGRESS_SHIFT ((uint32_t)0x10u)
#define BBC_GENERIC_NEED_FLAG_REC_CLAIM ((uint32_t)0x3u)
#define BBC_GENERIC_NEED_FLAG_REC_COMMIT ((uint32_t)0x6u)
#define BBC_GENERIC_NEED_FLAG_REC_DEL ((uint32_t)0x4u)
#define BBC_GENERIC_NEED_FLAG_REC_GET ((uint32_t)0x1u)
#define BBC_GENERIC_NEED_FLAG_REC_LIST ((uint32_t)0x5u)
#define BBC_GENERIC_NEED_FLAG_REC_PUT ((uint32_t)0x2u)
#define BBC_GENERIC_NEED_FLAG_REC_SEALED ((uint32_t)0x8u)
#define BBC_GENERIC_NEED_FLAG_REUSABLE ((uint32_t)0x100u)
#define BBC_GENERIC_NEED_FLAG_TLS_INBAND ((uint32_t)0x3u)
#define BBC_GENERIC_NEED_FLAG_TLS_MASK ((uint32_t)0xFu)
#define BBC_GENERIC_NEED_FLAG_TLS_MUTUAL ((uint32_t)0x2u)
#define BBC_GENERIC_NEED_FLAG_TLS_NONE ((uint32_t)0x0u)
#define BBC_GENERIC_NEED_FLAG_TLS_REQUIRED ((uint32_t)0x1u)
#define BBC_GENERIC_NEED_STATUS_ABSENT ((uint32_t)0x4u)
#define BBC_GENERIC_NEED_STATUS_CLOSED ((uint32_t)0x8u)
#define BBC_GENERIC_NEED_STATUS_DENIED ((uint32_t)0x1u)
#define BBC_GENERIC_NEED_STATUS_INVALID ((uint32_t)0xAu)
#define BBC_GENERIC_NEED_STATUS_LIMIT ((uint32_t)0x6u)
#define BBC_GENERIC_NEED_STATUS_OK ((uint32_t)0x0u)
#define BBC_GENERIC_NEED_STATUS_SKIPPED ((uint32_t)0x9u)
#define BBC_GENERIC_NEED_STATUS_TAKEN ((uint32_t)0x5u)
#define BBC_GENERIC_NEED_STATUS_TIMEOUT ((uint32_t)0x3u)
#define BBC_GENERIC_NEED_STATUS_TLS ((uint32_t)0x7u)
#define BBC_GENERIC_NEED_STATUS_UNAVAILABLE ((uint32_t)0x2u)
#define BBC_GENERIC_OPEN_DRY_RUN ((uint32_t)0x1u)
#define BBC_GENERIC_OPEN_FLAG_POOLED_ID_LEN ((uint32_t)0x8u)
#define BBC_GENERIC_OPEN_FLAG_REUSED ((uint64_t)0x1ull)
#define BBC_GENERIC_OPEN_FLAG_TLS_DONE ((uint64_t)0x4ull)
#define BBC_GENERIC_OPEN_FLAG_TLS_RESUMED ((uint64_t)0x2ull)
#define BBC_GENERIC_OPEN_NARRATE ((uint32_t)0x2u)
#define BBC_GENERIC_OP_APPEND ((uint32_t)0xAu)
#define BBC_GENERIC_OP_CHILD ((uint32_t)0xBu)
#define BBC_GENERIC_OP_CLOSE ((uint32_t)0x5u)
#define BBC_GENERIC_OP_CREDENTIAL ((uint32_t)0xCu)
#define BBC_GENERIC_OP_DIRECTORY ((uint32_t)0x9u)
#define BBC_GENERIC_OP_FETCH ((uint32_t)0x6u)
#define BBC_GENERIC_OP_OPEN ((uint32_t)0x1u)
#define BBC_GENERIC_OP_READ ((uint32_t)0x4u)
#define BBC_GENERIC_OP_RECORD ((uint32_t)0x8u)
#define BBC_GENERIC_OP_SECRET ((uint32_t)0x7u)
#define BBC_GENERIC_OP_STARTTLS ((uint32_t)0x2u)
#define BBC_GENERIC_OP_WRITE ((uint32_t)0x3u)
#define BBC_GENERIC_SECRET_SCHEMA "{\"type\":\"object\",\"required\":[\"$secret\"],\"properties\":{\"$secret\":{\"type\":\"integer\",\"minimum\":1,\"maximum\":65535}},\"additionalProperties\":false}"
#define BBC_GENERIC_SLAB_FACT_KIND_TEXT ((uint32_t)0x1u)
#define BBC_GENERIC_SLAB_FACT_KIND_U64 ((uint32_t)0x0u)
#define BBC_GENERIC_SLAB_FLAGS_BODY ((uint32_t)0x4u)
#define BBC_GENERIC_SLAB_FLAGS_BODY_SECRET ((uint32_t)0x40000u)
#define BBC_GENERIC_SLAB_FLAGS_CL_BODY_UNCHANGED ((uint32_t)0x8u)
#define BBC_GENERIC_SLAB_FLAGS_END ((uint32_t)0x2u)
#define BBC_GENERIC_SLAB_FLAGS_FINISH ((uint32_t)0x2000u)
#define BBC_GENERIC_SLAB_FLAGS_FINISH_CLOSED ((uint32_t)0x4000u)
#define BBC_GENERIC_SLAB_FLAGS_FORWARD ((uint32_t)0x20u)
#define BBC_GENERIC_SLAB_FLAGS_FWD_STREAM ((uint32_t)0x40u)
#define BBC_GENERIC_SLAB_FLAGS_HAS_PATH ((uint32_t)0x80000u)
#define BBC_GENERIC_SLAB_FLAGS_HAS_WAKE_AT ((uint32_t)0x20000u)
#define BBC_GENERIC_SLAB_FLAGS_LEDGER_UNREAD_TRUNCATED ((uint32_t)0x10000u)
#define BBC_GENERIC_SLAB_FLAGS_LEDGER_UNREAD_UNREADABLE ((uint32_t)0x8000u)
#define BBC_GENERIC_SLAB_FLAGS_RESPOND ((uint32_t)0x1u)
#define BBC_GENERIC_SLAB_FLAGS_TRAILERS ((uint32_t)0x10u)
#define BBC_GENERIC_SLAB_FLAGS_T_BODY ((uint32_t)0x800000u)
#define BBC_GENERIC_SLAB_FLAGS_T_CLOSE_ABORT ((uint32_t)0x4000000u)
#define BBC_GENERIC_SLAB_FLAGS_T_CLOSE_GRACEFUL ((uint32_t)0x2000000u)
#define BBC_GENERIC_SLAB_FLAGS_T_END_STREAM ((uint32_t)0x400000u)
#define BBC_GENERIC_SLAB_FLAGS_T_HEAD ((uint32_t)0x200000u)
#define BBC_GENERIC_SLAB_FLAGS_T_NO_NEW_STREAMS ((uint32_t)0x10000000u)
#define BBC_GENERIC_SLAB_FLAGS_T_SESSION ((uint32_t)0x20000000u)
#define BBC_GENERIC_SLAB_FLAGS_T_SESSION_MULTIPLEX ((uint32_t)0x40000000u)
#define BBC_GENERIC_SLAB_FLAGS_T_STREAM_BUSY ((uint32_t)0x8000000u)
#define BBC_GENERIC_SLAB_FLAGS_T_STREAM_END ((uint32_t)0x1000000u)
#define BBC_GENERIC_SLAB_FLAGS_T_TAKEN ((uint32_t)0x100000u)
#define BBC_GENERIC_SLAB_FLAGS_T_TRAILERS ((uint32_t)0x80000000u)
#define BBC_GENERIC_SLAB_FLAGS_UP_BODY ((uint32_t)0x100u)
#define BBC_GENERIC_SLAB_FLAGS_UP_BODY_UNCHANGED ((uint32_t)0x200u)
#define BBC_GENERIC_SLAB_FLAGS_UP_CUT ((uint32_t)0x1000u)
#define BBC_GENERIC_SLAB_FLAGS_UP_END ((uint32_t)0x400u)
#define BBC_GENERIC_SLAB_FLAGS_UP_OPEN ((uint32_t)0x800u)
#define BBC_GENERIC_SLAB_FLAGS_UP_ORIGIN_PATH ((uint32_t)0x80u)
#define BBC_GENERIC_SLAB_KNOWN_HEADER_ACCEPT ((uint16_t)0x0006u)
#define BBC_GENERIC_SLAB_KNOWN_HEADER_ACCEPT_ENCODING ((uint16_t)0x0007u)
#define BBC_GENERIC_SLAB_KNOWN_HEADER_AUTHORIZATION ((uint16_t)0x0012u)
#define BBC_GENERIC_SLAB_KNOWN_HEADER_CACHE_CONTROL ((uint16_t)0x000Bu)
#define BBC_GENERIC_SLAB_KNOWN_HEADER_CONNECTION ((uint16_t)0x0005u)
#define BBC_GENERIC_SLAB_KNOWN_HEADER_CONTENT_ENCODING ((uint16_t)0x0017u)
#define BBC_GENERIC_SLAB_KNOWN_HEADER_CONTENT_LENGTH ((uint16_t)0x0003u)
#define BBC_GENERIC_SLAB_KNOWN_HEADER_CONTENT_TYPE ((uint16_t)0x0002u)
#define BBC_GENERIC_SLAB_KNOWN_HEADER_COOKIE ((uint16_t)0x0013u)
#define BBC_GENERIC_SLAB_KNOWN_HEADER_DATE ((uint16_t)0x0008u)
#define BBC_GENERIC_SLAB_KNOWN_HEADER_HOST ((uint16_t)0x0001u)
#define BBC_GENERIC_SLAB_KNOWN_HEADER_LOCATION ((uint16_t)0x0016u)
#define BBC_GENERIC_SLAB_KNOWN_HEADER_NONE ((uint16_t)0x0000u)
#define BBC_GENERIC_SLAB_KNOWN_HEADER_RETRY_AFTER ((uint16_t)0x000Cu)
#define BBC_GENERIC_SLAB_KNOWN_HEADER_SERVER ((uint16_t)0x0009u)
#define BBC_GENERIC_SLAB_KNOWN_HEADER_SET_COOKIE ((uint16_t)0x0014u)
#define BBC_GENERIC_SLAB_KNOWN_HEADER_STRICT_TRANSPORT_SECURITY ((uint16_t)0x000Fu)
#define BBC_GENERIC_SLAB_KNOWN_HEADER_TRANSFER_ENCODING ((uint16_t)0x0004u)
#define BBC_GENERIC_SLAB_KNOWN_HEADER_USER_AGENT ((uint16_t)0x0015u)
#define BBC_GENERIC_SLAB_KNOWN_HEADER_VARY ((uint16_t)0x000Au)
#define BBC_GENERIC_SLAB_KNOWN_HEADER_X_BUSBAR_ROUTE_POLICY ((uint16_t)0x0010u)
#define BBC_GENERIC_SLAB_KNOWN_HEADER_X_BUSBAR_ROUTE_TARGET ((uint16_t)0x0011u)
#define BBC_GENERIC_SLAB_KNOWN_HEADER_X_CONTENT_TYPE_OPTIONS ((uint16_t)0x000Eu)
#define BBC_GENERIC_SLAB_KNOWN_HEADER_X_REQUEST_ID ((uint16_t)0x000Du)
#define BBC_GENERIC_SLAB_METHOD_CONNECT ((uint16_t)0x0008u)
#define BBC_GENERIC_SLAB_METHOD_CUSTOM ((uint16_t)0xFFFFu)
#define BBC_GENERIC_SLAB_METHOD_DELETE ((uint16_t)0x0004u)
#define BBC_GENERIC_SLAB_METHOD_GET ((uint16_t)0x0001u)
#define BBC_GENERIC_SLAB_METHOD_HEAD ((uint16_t)0x0006u)
#define BBC_GENERIC_SLAB_METHOD_NONE ((uint16_t)0x0000u)
#define BBC_GENERIC_SLAB_METHOD_OPTIONS ((uint16_t)0x0007u)
#define BBC_GENERIC_SLAB_METHOD_PATCH ((uint16_t)0x0005u)
#define BBC_GENERIC_SLAB_METHOD_POST ((uint16_t)0x0002u)
#define BBC_GENERIC_SLAB_METHOD_PUT ((uint16_t)0x0003u)
#define BBC_GENERIC_SLAB_METHOD_TRACE ((uint16_t)0x0009u)
#define BBC_GENERIC_SLAB_OP_PLANE_END ((uint16_t)0x0006u)
#define BBC_GENERIC_SLAB_OP_PLANE_PIECE_CLIENT ((uint16_t)0x0003u)
#define BBC_GENERIC_SLAB_OP_PLANE_PIECE_CORE ((uint16_t)0x0005u)
#define BBC_GENERIC_SLAB_OP_PLANE_PIECE_UPSTREAM ((uint16_t)0x0004u)
#define BBC_GENERIC_SLAB_OP_PLANE_PROBE ((uint16_t)0x0008u)
#define BBC_GENERIC_SLAB_OP_PLANE_RENDER ((uint16_t)0x0007u)
#define BBC_GENERIC_SLAB_OP_PLANE_REQUEST ((uint16_t)0x0001u)
#define BBC_GENERIC_SLAB_OP_PLANE_UPSTREAM ((uint16_t)0x0002u)
#define BBC_GENERIC_SLAB_OP_TRANSPORT_BEGIN ((uint16_t)0x0010u)
#define BBC_GENERIC_SLAB_OP_TRANSPORT_EMIT ((uint16_t)0x0012u)
#define BBC_GENERIC_SLAB_OP_TRANSPORT_INGEST ((uint16_t)0x0011u)
#define BBC_GENERIC_SLAB_OP_TRANSPORT_OTHER ((uint16_t)0x0014u)
#define BBC_GENERIC_SLAB_OP_TRANSPORT_TIMER ((uint16_t)0x0013u)
#define BBC_GENERIC_SLAB_PAIR_FLAGS_ALL ((uint16_t)0x000Fu)
#define BBC_GENERIC_SLAB_PAIR_FLAGS_PUBLIC ((uint16_t)0x0001u)
#define BBC_GENERIC_SLAB_PAIR_FLAGS_TRAILER ((uint16_t)0x0002u)
#define BBC_GENERIC_SLAB_PAIR_FLAGS_UPSTREAM ((uint16_t)0x0004u)
#define BBC_GENERIC_SLAB_PAIR_FLAGS_UTF8 ((uint16_t)0x0008u)
#define BBC_GENERIC_SLAB_PART_CLS_PLANE_MSG ((uint32_t)0xAu)
#define BBC_GENERIC_SLAB_PART_CLS_PLANE_UP_MSG ((uint32_t)0xBu)
#define BBC_GENERIC_SLAB_PART_CLS_STREAM_BODY ((uint32_t)0x4u)
#define BBC_GENERIC_SLAB_PART_CLS_STREAM_END ((uint32_t)0x5u)
#define BBC_GENERIC_SLAB_PART_CLS_STREAM_FULL ((uint32_t)0x8u)
#define BBC_GENERIC_SLAB_PART_CLS_STREAM_OPENED ((uint32_t)0x6u)
#define BBC_GENERIC_SLAB_PART_CLS_STREAM_RESET ((uint32_t)0x7u)
#define BBC_GENERIC_SLAB_PART_CLS_STREAM_WRITABLE ((uint32_t)0x9u)
#define BBC_GENERIC_SLAB_PART_CLS_WIRE_CONTROL ((uint32_t)0x0u)
#define BBC_GENERIC_SLAB_PART_CLS_WIRE_END ((uint32_t)0x3u)
#define BBC_GENERIC_SLAB_PART_CLS_WIRE_PAYLOAD ((uint32_t)0x1u)
#define BBC_GENERIC_SLAB_PART_CLS_WIRE_SEALED ((uint32_t)0x2u)
#define BBC_GENERIC_SLAB_VERSION ((uint16_t)0x0001u)
#define BBC_GENERIC_STAMP_FLAGS_KNOWN ((uint32_t)0x9u)
#define BBC_GENERIC_STAMP_FORMAT ((uint32_t)0x1u)
#define BBC_GENERIC_STAMP_LOCAL_BUILD ((uint32_t)0x1u)
#define BBC_GENERIC_STAMP_MAGIC {((uint8_t)0x42u), ((uint8_t)0x55u), ((uint8_t)0x53u), ((uint8_t)0x42u), ((uint8_t)0x41u), ((uint8_t)0x52u), ((uint8_t)0x0u), ((uint8_t)0x50u), ((uint8_t)0x4Cu), ((uint8_t)0x55u), ((uint8_t)0x47u), ((uint8_t)0x53u), ((uint8_t)0x54u), ((uint8_t)0x41u), ((uint8_t)0x4Du), ((uint8_t)0x50u)}
#define BBC_GENERIC_STAMP_OUT_OF_PROCESS ((uint32_t)0x8u)
#define BBC_GENERIC_STRUCT_ANSWER_SLAB "size=88;align=8;version:u16@0;op:u16@2;flags:u32@4;status:u16@8;method_id:u16@10;n_pairs:u16@12;n_facts:u16@14;n_usage:u16@16;n_parts:u16@18;n_ext:u16@20;_r0:u16@22;taken:u64@24;wake_at:u64@32;stream:u64@40;path:SPAN@48;body:SPAN@56;lists_at:u32@64;arena_at:u32@68;text_len:u32@72;secret_at:u32@76;arena_len:u32@80;ext_at:u32@84"
#define BBC_GENERIC_STRUCT_BOOT_LINE_REC "size=8;align=4;kind:u32@0;_r:u32@4"
#define BBC_GENERIC_STRUCT_BYTES "size=16;align=8;ptr:ptr<u8>@0;len:usize@8"
#define BBC_GENERIC_STRUCT_CALL "size=72;align=8;session:u64@0;mono_ns:u64@8;head:BYTES@16;texts:SLICE<STR>@32;blobs:SLICE<BYTES>@48;pairs:u64@64"
#define BBC_GENERIC_STRUCT_CEILING_REC "size=16;align=8;method:u64@0;micros:u64@8"
#define BBC_GENERIC_STRUCT_CORE_CFG_REC "size=8;align=4;section:u32@0;name_len:u32@4"
#define BBC_GENERIC_STRUCT_CRYPTO_REQ "size=80;align=8;alg:u32@0;key_form:u32@4;param:u64@8;key:BYTES@16;data:BYTES@32;aux:BYTES@48;aad:BYTES@64"
#define BBC_GENERIC_STRUCT_CRYPTO_RET "size=24;align=8;status:u32@0;_r:u32@4;out:RAW_LENT@8"
#define BBC_GENERIC_STRUCT_CTX "size=8;align=8;word:usize@0"
#define BBC_GENERIC_STRUCT_DEPLOYMENT_ID "size=16;align=1;0:u8[16]@0"
#define BBC_GENERIC_STRUCT_DIR_FACTS "size=16;align=8;state:u32@0;more:u32@4;active:u64@8"
#define BBC_GENERIC_STRUCT_DRAIN_HEAD "size=8;align=8;deadline_ms:u64@0"
#define BBC_GENERIC_STRUCT_ENDPOINT_PATH_REC "size=8;align=4;purpose:u32@0;_r:u32@4"
#define BBC_GENERIC_STRUCT_ENDPOINT_REC "size=8;align=4;op:u32@0;flags:u32@4"
#define BBC_GENERIC_STRUCT_ENGINE_VERSION "size=8;align=2;major:u16@0;minor:u16@2;patch:u16@4;_reserved:u16@6"
#define BBC_GENERIC_STRUCT_FACT_REC "size=16;align=8;key:u32@0;_r:u32@4;value:u64@8"
#define BBC_GENERIC_STRUCT_FACT_SLOT "size=16;align=8;key:u32@0;kind:u32@4;value:u64@8"
#define BBC_GENERIC_STRUCT_FACT_TEXT_REC "size=8;align=4;key:u32@0;_r:u32@4"
#define BBC_GENERIC_STRUCT_FAIL_REC "size=8;align=4;status:u32@0;code:u32@4"
#define BBC_GENERIC_STRUCT_FORMATS_REC "size=24;align=4;settings:u32@0;settings_oldest:u32@4;data:u32@8;data_oldest:u32@12;flags:u32@16;_r:u32@20"
#define BBC_GENERIC_STRUCT_HEALTH_REC "size=8;align=4;state:u32@0;_r:u32@4"
#define BBC_GENERIC_STRUCT_HOST "size=88;align=8;size:u32@0;count:u32@4;ctx:usize@8;fns:HOST_FNS@16"
#define BBC_GENERIC_STRUCT_HOST_FNS "size=72;align=8;now:fn?(CTX)->u64@0;mono:fn?(CTX)->u64@8;random:fn?(CTX,usize)->CRYPTO_RET@16;crypto:fn?(CTX,ptr<CRYPTO_REQ>)->CRYPTO_RET@24;log:fn?(CTX,u32,u32,STR)@32;log_level:fn?(CTX)->u32@40;grow:fn?(CTX,ptr<RAW_OUT>,usize)->bool@48;deployment:fn?(CTX)->DEPLOYMENT_ID@56;service:fn?(CTX,u64,ptr<CALL>,ptr<RAW_OUT>)->STATUS@64"
#define BBC_GENERIC_STRUCT_INSTANCE_REC "size=8;align=8;inst:u64@0"
#define BBC_GENERIC_STRUCT_LEDGER_REC "size=8;align=8;total_micros:u64@0"
#define BBC_GENERIC_STRUCT_MASK_REC "size=8;align=8;mask:u64@0"
#define BBC_GENERIC_STRUCT_METRIC_DECL "size=8;align=4;id:u32@0;kind:u32@4"
#define BBC_GENERIC_STRUCT_METRIC_OBS "size=16;align=8;id:u32@0;op:u32@4;value:f64@8"
#define BBC_GENERIC_STRUCT_NEED_REC "size=48;align=8;op:u32@0;flags:u32@4;a:u64@8;b:u64@16;secret:u32@24;trust:u32@28;lens:u32[4]@32"
#define BBC_GENERIC_STRUCT_NEED_RES_REC "size=40;align=8;op:u32@0;status:u32@4;a:u64@8;b:u64@16;lens:u32[2]@24;_r:u64@32"
#define BBC_GENERIC_STRUCT_PAIR "size=32;align=8;name:STR@0;value:BYTES@16"
#define BBC_GENERIC_STRUCT_PAIR_REC "size=8;align=4;name_len:u32@0;_r:u32@4"
#define BBC_GENERIC_STRUCT_PAIR_SLOT "size=20;align=4;name:SPAN@0;value:SPAN@8;known_id:u16@16;flags:u16@18"
#define BBC_GENERIC_STRUCT_PART_SLOT "size=24;align=8;bytes:SPAN@0;stream:u64@8;cls:u32@16;flags:u32@20"
#define BBC_GENERIC_STRUCT_PLUGIN "size=96;align=8;size:u32@0;entries:u32@4;stamp:ptr<STAMP_BYTES>@8;table:ptr<fn?(ptr,ptr<HOST>,ptr<CALL>,ptr<RAW_OUT>)->STATUS>@16;describe:fn?(ptr,ptr<HOST>,ptr<CALL>,ptr<RAW_OUT>)->STATUS@24;open:fn?(ptr,ptr<HOST>,ptr<CALL>,ptr<RAW_OUT>)->STATUS@32;resume:fn?(ptr,ptr<HOST>,ptr<CALL>,ptr<RAW_OUT>)->STATUS@40;cancel:fn?(ptr,u64)->STATUS@48;close:fn?(ptr)->STATUS@56;former_names:STR@64;health:fn?(ptr,ptr<HOST>,ptr<CALL>,ptr<RAW_OUT>)->STATUS@80;drain:fn?(ptr,ptr<HOST>,ptr<CALL>,ptr<RAW_OUT>)->STATUS@88"
#define BBC_GENERIC_STRUCT_RAW_LENT "size=16;align=8;ptr:ptr<u8>@0;len:usize@8"
#define BBC_GENERIC_STRUCT_RAW_OUT "size=24;align=8;ptr:ptr<u8>@0;len:usize@8;cap:usize@16"
#define BBC_GENERIC_STRUCT_REC_DEL_REC "size=8;align=4;flags:u32@0;_r:u32@4"
#define BBC_GENERIC_STRUCT_REC_HEAD "size=8;align=4;tag:u16@0;_r:u16@2;len:u32@4"
#define BBC_GENERIC_STRUCT_REC_PRED_REC "size=8;align=4;flags:u32@0;key_len:u32@4"
#define BBC_GENERIC_STRUCT_REC_PUT_REC "size=16;align=8;flags:u32@0;key_len:u32@4;ttl_s:u64@8"
#define BBC_GENERIC_STRUCT_SLICE "size=16;align=8;ptr:ptr<T>@0;len:usize@8"
#define BBC_GENERIC_STRUCT_SPAN "size=8;align=4;off:u32@0;len:u32@4"
#define BBC_GENERIC_STRUCT_STAMP "size=272;align=8;magic:u8[16]@0;format:u32@16;size:u32@20;kind:u32@24;kind_abi:u32@28;core_abi:u32@32;flags:u32@36;layout:u64@40;core_layout:u64@48;kind_minor:u32@56;core_minor:u32@60;kind_revision:u32@64;_reserved2:u8[4]@68;engine_min:ENGINE_VERSION@72;engine_max:ENGINE_VERSION@80;name:u8[64]@88;version:u8[32]@152;target:u8[32]@184;build_id:u8[32]@216;crypto:u8[8]@248;_reserved:u8[16]@256"
#define BBC_GENERIC_STRUCT_STAMP_BYTES "size=272;align=8;0:u8[272]@0"
#define BBC_GENERIC_STRUCT_STATUS "size=4;align=4;0:u32@0"
#define BBC_GENERIC_STRUCT_STR "size=16;align=8;0:BYTES@0"
#define BBC_GENERIC_STRUCT_TOKEN_REC "size=8;align=8;token:u64@0"
#define BBC_GENERIC_STRUCT_U32_REC "size=8;align=4;value:u32@0;_r:u32@4"
#define BBC_GENERIC_STRUCT_U64_REC "size=8;align=8;value:u64@0"
#define BBC_GENERIC_STRUCT_USAGE_SLOT "size=16;align=8;name:SPAN@0;micros:u64@8"
#define BBC_GENERIC_SYMBOL {((uint8_t)0x62u), ((uint8_t)0x75u), ((uint8_t)0x73u), ((uint8_t)0x62u), ((uint8_t)0x61u), ((uint8_t)0x72u), ((uint8_t)0x5Fu), ((uint8_t)0x70u), ((uint8_t)0x6Cu), ((uint8_t)0x75u), ((uint8_t)0x67u), ((uint8_t)0x69u), ((uint8_t)0x6Eu), ((uint8_t)0x0u)}
#define BBC_GENERIC_TAG_ANSWER_SLAB ((uint16_t)0x0063u)
#define BBC_GENERIC_TAG_BOOT_LINE ((uint16_t)0x0076u)
#define BBC_GENERIC_TAG_CONFIG ((uint16_t)0x000Bu)
#define BBC_GENERIC_TAG_CORE_CFG ((uint16_t)0x000Cu)
#define BBC_GENERIC_TAG_D_CEILING ((uint16_t)0x0044u)
#define BBC_GENERIC_TAG_D_ENDPOINT_PATH ((uint16_t)0x004Fu)
#define BBC_GENERIC_TAG_D_ERRORS ((uint16_t)0x004Cu)
#define BBC_GENERIC_TAG_D_FACTS ((uint16_t)0x0041u)
#define BBC_GENERIC_TAG_D_FORMATS ((uint16_t)0x004Eu)
#define BBC_GENERIC_TAG_D_LEDGER ((uint16_t)0x0050u)
#define BBC_GENERIC_TAG_D_LEDGER_SUM ((uint16_t)0x0051u)
#define BBC_GENERIC_TAG_D_MAX_OUT ((uint16_t)0x0043u)
#define BBC_GENERIC_TAG_D_METHODS ((uint16_t)0x0040u)
#define BBC_GENERIC_TAG_D_METRIC ((uint16_t)0x0047u)
#define BBC_GENERIC_TAG_D_REF_PATH ((uint16_t)0x0049u)
#define BBC_GENERIC_TAG_D_SCHEMA ((uint16_t)0x0042u)
#define BBC_GENERIC_TAG_D_SECRET_PATH ((uint16_t)0x0045u)
#define BBC_GENERIC_TAG_D_TRUST_PATH ((uint16_t)0x0046u)
#define BBC_GENERIC_TAG_ENDPOINT ((uint16_t)0x0075u)
#define BBC_GENERIC_TAG_ERROR ((uint16_t)0x000Du)
#define BBC_GENERIC_TAG_FACT ((uint16_t)0x0006u)
#define BBC_GENERIC_TAG_FACT_TEXT ((uint16_t)0x0007u)
#define BBC_GENERIC_TAG_FAIL ((uint16_t)0x0002u)
#define BBC_GENERIC_TAG_HEALTH ((uint16_t)0x0077u)
#define BBC_GENERIC_TAG_INSTANCE ((uint16_t)0x0009u)
#define BBC_GENERIC_TAG_LEDGER ((uint16_t)0x0061u)
#define BBC_GENERIC_TAG_LEDGER_UNREAD ((uint16_t)0x0062u)
#define BBC_GENERIC_TAG_METRIC ((uint16_t)0x0060u)
#define BBC_GENERIC_TAG_NEED ((uint16_t)0x0004u)
#define BBC_GENERIC_TAG_NEED_RES ((uint16_t)0x0005u)
#define BBC_GENERIC_TAG_PAIR ((uint16_t)0x0008u)
#define BBC_GENERIC_TAG_REC_DEL ((uint16_t)0x006Au)
#define BBC_GENERIC_TAG_REC_PRED ((uint16_t)0x0068u)
#define BBC_GENERIC_TAG_REC_PUT ((uint16_t)0x0069u)
#define BBC_GENERIC_TAG_RETIRED {((uint16_t)0x0048u), ((uint16_t)0x004Au), ((uint16_t)0x004Bu), ((uint16_t)0x004Du)}
#define BBC_GENERIC_TAG_TEXT ((uint16_t)0x0001u)
#define BBC_GENERIC_TAG_TOKEN ((uint16_t)0x0003u)
#define BBC_GENERIC_TAG_USES_VOCAB_CONVERSATION1 "vocab.conversation1"
#define BBC_GENERIC_TAG_USES_VOCAB_HEAD1 "vocab.head1"
#define BBC_GENERIC_TAG_USES_VOCAB_IDENTITY1 "vocab.identity1"
#define BBC_GENERIC_TOKEN_SESSION ((uint64_t)0x8000000000000000ull)
#define BBC_GENERIC_TRUST_SCHEMA "{\"type\":\"object\",\"required\":[\"$trust\"],\"properties\":{\"$trust\":{\"type\":\"integer\",\"minimum\":1,\"maximum\":65535}},\"additionalProperties\":false}"
#define BBC_GENERIC_TYPE_CANCEL_FN "fn(ptr,u64)->STATUS"
#define BBC_GENERIC_TYPE_CLOSE_FN "fn(ptr)->STATUS"
#define BBC_GENERIC_TYPE_ENTRY "fn(ptr,ptr<HOST>,ptr<CALL>,ptr<RAW_OUT>)->STATUS"
#define BBC_GENERIC_TYPE_TOKEN "u64"
#define BBC_GENERIC_VOCAB_CONVERSATION1_TAG_CONVERSATION ((uint16_t)0x0030u)
typedef struct {
    uint32_t name_len;
    uint32_t len;
} bbc_generic_vocab_head1_sealed_pair_rec;
_Static_assert(sizeof(bbc_generic_vocab_head1_sealed_pair_rec) == 8 && _Alignof(bbc_generic_vocab_head1_sealed_pair_rec) == 4 && offsetof(bbc_generic_vocab_head1_sealed_pair_rec, name_len) == 0 && offsetof(bbc_generic_vocab_head1_sealed_pair_rec, len) == 4, "bbc_generic_vocab_head1_sealed_pair_rec");
#define BBC_GENERIC_VOCAB_HEAD1_STRUCT_SEALED_PAIR_REC "size=8;align=4;name_len:u32@0;len:u32@4"
#define BBC_GENERIC_VOCAB_HEAD1_TAG_H_AUTHORITY ((uint16_t)0x0022u)
#define BBC_GENERIC_VOCAB_HEAD1_TAG_H_BODY_LEN ((uint16_t)0x0026u)
#define BBC_GENERIC_VOCAB_HEAD1_TAG_H_BUDGET_NS ((uint16_t)0x0025u)
#define BBC_GENERIC_VOCAB_HEAD1_TAG_H_METHOD ((uint16_t)0x0020u)
#define BBC_GENERIC_VOCAB_HEAD1_TAG_H_PATH ((uint16_t)0x0021u)
#define BBC_GENERIC_VOCAB_HEAD1_TAG_H_SCHEME ((uint16_t)0x0023u)
#define BBC_GENERIC_VOCAB_HEAD1_TAG_H_SEALED_PAIR ((uint16_t)0x0027u)
#define BBC_GENERIC_VOCAB_HEAD1_TAG_H_SEALED_QUERY ((uint16_t)0x0028u)
#define BBC_GENERIC_VOCAB_HEAD1_TAG_H_STATUS ((uint16_t)0x0024u)
#define BBC_GENERIC_VOCAB_IDENTITY1_TAG_ID_CLAIM ((uint16_t)0x0052u)
#define BBC_GENERIC_VOCAB_IDENTITY1_TAG_ID_GROUP ((uint16_t)0x0051u)
#define BBC_GENERIC_VOCAB_IDENTITY1_TAG_ID_SUBJECT ((uint16_t)0x0050u)
#define BBC_GENERIC_VOCAB_NET1_FETCH_STATUS_ONLY ((uint32_t)0x1000000u)
typedef struct {
    uint32_t route;
    uint32_t scope;
    uint32_t money;
    uint32_t callers;
} bbc_generic_vocab_route1_route_admission_rec;
_Static_assert(sizeof(bbc_generic_vocab_route1_route_admission_rec) == 16 && _Alignof(bbc_generic_vocab_route1_route_admission_rec) == 4 && offsetof(bbc_generic_vocab_route1_route_admission_rec, route) == 0 && offsetof(bbc_generic_vocab_route1_route_admission_rec, scope) == 4 && offsetof(bbc_generic_vocab_route1_route_admission_rec, money) == 8 && offsetof(bbc_generic_vocab_route1_route_admission_rec, callers) == 12, "bbc_generic_vocab_route1_route_admission_rec");
typedef struct {
    uint32_t route;
    uint32_t methods;
    uint32_t flags;
    uint32_t auth;
} bbc_generic_vocab_route1_route_rec;
_Static_assert(sizeof(bbc_generic_vocab_route1_route_rec) == 16 && _Alignof(bbc_generic_vocab_route1_route_rec) == 4 && offsetof(bbc_generic_vocab_route1_route_rec, route) == 0 && offsetof(bbc_generic_vocab_route1_route_rec, methods) == 4 && offsetof(bbc_generic_vocab_route1_route_rec, flags) == 8 && offsetof(bbc_generic_vocab_route1_route_rec, auth) == 12, "bbc_generic_vocab_route1_route_rec");
#define BBC_GENERIC_VOCAB_ROUTE1_CALLERS_DISTINCT ((uint32_t)0x2u)
#define BBC_GENERIC_VOCAB_ROUTE1_CALLERS_SHARED ((uint32_t)0x1u)
#define BBC_GENERIC_VOCAB_ROUTE1_CHALLENGE_MAX ((size_t)0x100ull)
#define BBC_GENERIC_VOCAB_ROUTE1_MONEY_NONE ((uint32_t)0x1u)
#define BBC_GENERIC_VOCAB_ROUTE1_MONEY_UNIT ((uint32_t)0x2u)
#define BBC_GENERIC_VOCAB_ROUTE1_ROUTE_ADMIN ((uint32_t)0x2u)
#define BBC_GENERIC_VOCAB_ROUTE1_ROUTE_ALL ((uint32_t)0x1Fu)
#define BBC_GENERIC_VOCAB_ROUTE1_ROUTE_CATALOG ((uint32_t)0x1u)
#define BBC_GENERIC_VOCAB_ROUTE1_ROUTE_LINE ((uint32_t)0x4u)
#define BBC_GENERIC_VOCAB_ROUTE1_ROUTE_RECOVERY ((uint32_t)0x8u)
#define BBC_GENERIC_VOCAB_ROUTE1_ROUTE_UPGRADE ((uint32_t)0x10u)
#define BBC_GENERIC_VOCAB_ROUTE1_SCOPE_NONE ((uint32_t)0x1u)
#define BBC_GENERIC_VOCAB_ROUTE1_SCOPE_SELECTED ((uint32_t)0x4u)
#define BBC_GENERIC_VOCAB_ROUTE1_SCOPE_WALK ((uint32_t)0x2u)
#define BBC_GENERIC_VOCAB_ROUTE1_STRUCT_ROUTE_ADMISSION_REC "size=16;align=4;route:u32@0;scope:u32@4;money:u32@8;callers:u32@12"
#define BBC_GENERIC_VOCAB_ROUTE1_STRUCT_ROUTE_REC "size=16;align=4;route:u32@0;methods:u32@4;flags:u32@8;auth:u32@12"
#define BBC_GENERIC_VOCAB_ROUTE1_WHO_ALL ((uint32_t)0x3Fu)
#define BBC_GENERIC_VOCAB_ROUTE1_WHO_OPERATOR ((uint32_t)0x20u)
#define BBC_GENERIC_VOCAB_ROUTE1_WHO_OPTIONAL ((uint32_t)0x2u)
#define BBC_GENERIC_VOCAB_ROUTE1_WHO_PRINCIPAL ((uint32_t)0x1u)
#define BBC_GENERIC_VOCAB_ROUTE1_WHO_PUBLIC ((uint32_t)0x4u)
#define BBC_GENERIC_VOCAB_ROUTE1_WHO_SIGNED_INGRESS ((uint32_t)0x10u)
#define BBC_GENERIC_VOCAB_ROUTE1_WHO_TICKET ((uint32_t)0x8u)
#define BBC_GENERIC_VOCAB_ROUTE1_WHO_YIELDS_PRINCIPAL ((uint32_t)0x9u)
