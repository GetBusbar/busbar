typedef struct {
    int64_t remaining_micros;
    int64_t spend_micros_at_current_rate;
    uint64_t window_start_s;
    uint32_t flags;
    uint32_t _r;
} bbc_hook_budget_rec;
_Static_assert(sizeof(bbc_hook_budget_rec) == 32 && _Alignof(bbc_hook_budget_rec) == 8 && offsetof(bbc_hook_budget_rec, remaining_micros) == 0 && offsetof(bbc_hook_budget_rec, spend_micros_at_current_rate) == 8 && offsetof(bbc_hook_budget_rec, window_start_s) == 16 && offsetof(bbc_hook_budget_rec, flags) == 24 && offsetof(bbc_hook_budget_rec, _r) == 28, "bbc_hook_budget_rec");
typedef struct {
    uint32_t index;
    uint32_t flags;
    uint64_t latency_ms;
    int64_t budget_remaining_micros;
    uint32_t error_rate_ppm;
    uint32_t breaker;
    uint32_t rate_headroom_ppm;
    uint32_t latency_p95_ms;
    uint32_t weight;
    uint32_t available_concurrency;
} bbc_hook_candidate_rec;
_Static_assert(sizeof(bbc_hook_candidate_rec) == 48 && _Alignof(bbc_hook_candidate_rec) == 8 && offsetof(bbc_hook_candidate_rec, index) == 0 && offsetof(bbc_hook_candidate_rec, flags) == 4 && offsetof(bbc_hook_candidate_rec, latency_ms) == 8 && offsetof(bbc_hook_candidate_rec, budget_remaining_micros) == 16 && offsetof(bbc_hook_candidate_rec, error_rate_ppm) == 24 && offsetof(bbc_hook_candidate_rec, breaker) == 28 && offsetof(bbc_hook_candidate_rec, rate_headroom_ppm) == 32 && offsetof(bbc_hook_candidate_rec, latency_p95_ms) == 36 && offsetof(bbc_hook_candidate_rec, weight) == 40 && offsetof(bbc_hook_candidate_rec, available_concurrency) == 44, "bbc_hook_candidate_rec");
typedef struct {
    double price_per_unit;
    double expected_units;
    uint32_t flags;
    uint32_t _r;
} bbc_hook_cost_term_rec;
_Static_assert(sizeof(bbc_hook_cost_term_rec) == 24 && _Alignof(bbc_hook_cost_term_rec) == 8 && offsetof(bbc_hook_cost_term_rec, price_per_unit) == 0 && offsetof(bbc_hook_cost_term_rec, expected_units) == 8 && offsetof(bbc_hook_cost_term_rec, flags) == 16 && offsetof(bbc_hook_cost_term_rec, _r) == 20, "bbc_hook_cost_term_rec");
typedef struct {
    uint32_t mask;
    uint32_t _r;
} bbc_hook_points;
_Static_assert(sizeof(bbc_hook_points) == 8 && _Alignof(bbc_hook_points) == 4 && offsetof(bbc_hook_points, mask) == 0 && offsetof(bbc_hook_points, _r) == 4, "bbc_hook_points");
typedef struct {
    uint32_t verb;
    uint32_t reject_status;
} bbc_hook_verdict;
_Static_assert(sizeof(bbc_hook_verdict) == 8 && _Alignof(bbc_hook_verdict) == 4 && offsetof(bbc_hook_verdict, verb) == 0 && offsetof(bbc_hook_verdict, reject_status) == 4, "bbc_hook_verdict");
#define BBC_HOOK_ABI ((uint32_t)2u)
#define BBC_HOOK_BREAKER_CLOSED ((uint32_t)0x1u)
#define BBC_HOOK_BREAKER_HALF_OPEN ((uint32_t)0x3u)
#define BBC_HOOK_BREAKER_OPEN ((uint32_t)0x2u)
#define BBC_HOOK_B_HAS_SPEND ((uint32_t)0x1u)
#define BBC_HOOK_CALL_00_ON "call;head=u32@0;texts=0;blobs=bytes"
#define BBC_HOOK_CALL_01_ON_IO "chain;head=u32@0;texts=0;blobs=bytes"
#define BBC_HOOK_COST_UNPRICED ((uint32_t)0x1u)
#define BBC_HOOK_C_HAS_BREAKER ((uint32_t)0x40u)
#define BBC_HOOK_C_HAS_BUDGET ((uint32_t)0x2u)
#define BBC_HOOK_C_HAS_ERROR_RATE ((uint32_t)0x20u)
#define BBC_HOOK_C_HAS_LATENCY ((uint32_t)0x1u)
#define BBC_HOOK_C_HAS_LATENCY_P95 ((uint32_t)0x80u)
#define BBC_HOOK_C_HAS_RATE_HEADROOM ((uint32_t)0x4u)
#define BBC_HOOK_FB_RETIRED ((uint64_t)0x6ull)
#define BBC_HOOK_FB_WANTS_CONTENT ((uint64_t)0x1ull)
#define BBC_HOOK_KIND ((uint32_t)4u)
#define BBC_HOOK_M_ON ((uint64_t)0x1ull)
#define BBC_HOOK_M_ON_IO ((uint64_t)0x2ull)
#define BBC_HOOK_POINT_NOTIFY ((uint32_t)0x3u)
#define BBC_HOOK_POINT_REWRITE ((uint32_t)0x2u)
#define BBC_HOOK_POINT_ROUTE ((uint32_t)0x1u)
#define BBC_HOOK_REQUIRED ((uint64_t)0x0ull)
#define BBC_HOOK_RETIRED "0x0101,0x010B"
#define BBC_HOOK_RETIRED_VALUES {{"S_PLANE", ((uint32_t)0x119u)}, {"S_STAGE_MODEL", ((uint32_t)0x115u)}, {"C_HAS_CONTEXT_MAX", ((uint32_t)0x8u)}, {"C_HAS_COST", ((uint32_t)0x10u)}}
#define BBC_HOOK_SESSION ((uint32_t)0u)
#define BBC_HOOK_STAGE_CANDIDATE ((uint64_t)0x1ull)
#define BBC_HOOK_STAGE_OUTPUT ((uint64_t)0x4ull)
#define BBC_HOOK_STAGE_RESPONSE ((uint64_t)0x3ull)
#define BBC_HOOK_STAGE_ROUTING ((uint64_t)0x2ull)
#define BBC_HOOK_STRUCT_BUDGET_REC "size=32;align=8;remaining_micros:i64@0;spend_micros_at_current_rate:i64@8;window_start_s:u64@16;flags:u32@24;_r:u32@28"
#define BBC_HOOK_STRUCT_CANDIDATE_REC "size=48;align=8;index:u32@0;flags:u32@4;latency_ms:u64@8;budget_remaining_micros:i64@16;error_rate_ppm:u32@24;breaker:u32@28;rate_headroom_ppm:u32@32;latency_p95_ms:u32@36;weight:u32@40;available_concurrency:u32@44"
#define BBC_HOOK_STRUCT_COST_TERM_REC "size=24;align=8;price_per_unit:f64@0;expected_units:f64@8;flags:u32@16;_r:u32@20"
#define BBC_HOOK_STRUCT_POINTS "size=8;align=4;mask:u32@0;_r:u32@4"
#define BBC_HOOK_STRUCT_VERDICT "size=8;align=4;verb:u32@0;reject_status:u32@4"
#define BBC_HOOK_S_ATTEMPT ((uint32_t)0x109u)
#define BBC_HOOK_S_BUDGET_REMAINING_MICROS ((uint32_t)0x107u)
#define BBC_HOOK_S_CONTENT_TYPE ((uint32_t)0x116u)
#define BBC_HOOK_S_GROUP ((uint32_t)0x118u)
#define BBC_HOOK_S_INGRESS_PROTOCOL ((uint32_t)0x110u)
#define BBC_HOOK_S_KEY_ID ((uint32_t)0x111u)
#define BBC_HOOK_S_KEY_NAME ((uint32_t)0x112u)
#define BBC_HOOK_S_OUTCOME ((uint32_t)0x10Cu)
#define BBC_HOOK_S_PREVIOUS_FAILURE ((uint32_t)0x10Au)
#define BBC_HOOK_S_REMAINING_CANDIDATES ((uint32_t)0x113u)
#define BBC_HOOK_S_ROUTING_POLICY ((uint32_t)0x10Eu)
#define BBC_HOOK_S_SET ((uint32_t)0x10Fu)
#define BBC_HOOK_S_STAGE ((uint32_t)0x114u)
#define BBC_HOOK_S_STAGE_MEMBER ((uint32_t)0x117u)
#define BBC_HOOK_S_STATUS ((uint32_t)0x10Du)
#define BBC_HOOK_S_USER_SUBJECT ((uint32_t)0x108u)
#define BBC_HOOK_TAG_BODY ((uint16_t)0x0105u)
#define BBC_HOOK_TAG_BUDGET ((uint16_t)0x0107u)
#define BBC_HOOK_TAG_B_GROUP ((uint16_t)0x010Au)
#define BBC_HOOK_TAG_B_ID ((uint16_t)0x0108u)
#define BBC_HOOK_TAG_B_PERIOD ((uint16_t)0x0109u)
#define BBC_HOOK_TAG_CANDIDATE ((uint16_t)0x0100u)
#define BBC_HOOK_TAG_CONTENT ((uint16_t)0x0116u)
#define BBC_HOOK_TAG_C_COST_TERM ((uint16_t)0x0104u)
#define BBC_HOOK_TAG_C_MEMBER ((uint16_t)0x010Cu)
#define BBC_HOOK_TAG_C_PROVIDER ((uint16_t)0x0102u)
#define BBC_HOOK_TAG_C_TAG ((uint16_t)0x0103u)
#define BBC_HOOK_TAG_C_TAG_PAIR ((uint16_t)0x010Du)
#define BBC_HOOK_TAG_C_TIER ((uint16_t)0x0106u)
#define BBC_HOOK_TAG_D_POINTS ((uint16_t)0x0180u)
#define BBC_HOOK_TAG_D_WORD ((uint16_t)0x0181u)
#define BBC_HOOK_TAG_MESSAGE ((uint16_t)0x0113u)
#define BBC_HOOK_TAG_ORDER ((uint16_t)0x0111u)
#define BBC_HOOK_TAG_P_FIELD ((uint16_t)0x0115u)
#define BBC_HOOK_TAG_RESTRICT ((uint16_t)0x0112u)
#define BBC_HOOK_TAG_REWRITE ((uint16_t)0x0114u)
#define BBC_HOOK_TAG_VERDICT ((uint16_t)0x0110u)
#define BBC_HOOK_USES_CONVERSATION "vocab.conversation1"
#define BBC_HOOK_VERB_ABSTAIN ((uint32_t)0x0u)
#define BBC_HOOK_VERB_PREFER ((uint32_t)0x1u)
#define BBC_HOOK_VERB_PRIORITIZE ((uint32_t)0x2u)
#define BBC_HOOK_VERB_REJECT ((uint32_t)0x4u)
#define BBC_HOOK_VERB_RESTRICT ((uint32_t)0x3u)
#define BBC_HOOK_VERB_REWRITE ((uint32_t)0x5u)
