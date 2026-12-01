typedef struct {
    uint32_t verdict;
    uint32_t class;
    uint64_t retry_after_s;
} bbc_plane_attempt_rec;
_Static_assert(sizeof(bbc_plane_attempt_rec) == 16 && _Alignof(bbc_plane_attempt_rec) == 8 && offsetof(bbc_plane_attempt_rec, verdict) == 0 && offsetof(bbc_plane_attempt_rec, class) == 4 && offsetof(bbc_plane_attempt_rec, retry_after_s) == 8, "bbc_plane_attempt_rec");
typedef struct {
    uint32_t verdict;
    uint32_t action_len;
} bbc_plane_audit_rec;
_Static_assert(sizeof(bbc_plane_audit_rec) == 8 && _Alignof(bbc_plane_audit_rec) == 4 && offsetof(bbc_plane_audit_rec, verdict) == 0 && offsetof(bbc_plane_audit_rec, action_len) == 4, "bbc_plane_audit_rec");
typedef struct {
    uint32_t lookup;
    uint32_t _r;
    uint64_t len;
    uint64_t broken_at;
} bbc_plane_chain_state;
_Static_assert(sizeof(bbc_plane_chain_state) == 24 && _Alignof(bbc_plane_chain_state) == 8 && offsetof(bbc_plane_chain_state, lookup) == 0 && offsetof(bbc_plane_chain_state, _r) == 4 && offsetof(bbc_plane_chain_state, len) == 8 && offsetof(bbc_plane_chain_state, broken_at) == 16, "bbc_plane_chain_state");
typedef struct {
    uint64_t generation;
    uint64_t slot;
    uint32_t greet;
    uint32_t _r;
} bbc_plane_chan_attach;
_Static_assert(sizeof(bbc_plane_chan_attach) == 24 && _Alignof(bbc_plane_chan_attach) == 8 && offsetof(bbc_plane_chan_attach, generation) == 0 && offsetof(bbc_plane_chan_attach, slot) == 8 && offsetof(bbc_plane_chan_attach, greet) == 16 && offsetof(bbc_plane_chan_attach, _r) == 20, "bbc_plane_chan_attach");
typedef struct {
    uint32_t exchange;
    uint32_t carrier;
    uint32_t flags;
    uint32_t framing;
} bbc_plane_chan_rec;
_Static_assert(sizeof(bbc_plane_chan_rec) == 16 && _Alignof(bbc_plane_chan_rec) == 4 && offsetof(bbc_plane_chan_rec, exchange) == 0 && offsetof(bbc_plane_chan_rec, carrier) == 4 && offsetof(bbc_plane_chan_rec, flags) == 8 && offsetof(bbc_plane_chan_rec, framing) == 12, "bbc_plane_chan_rec");
typedef struct {
    uint32_t check;
    uint32_t _r;
} bbc_plane_commit_rec;
_Static_assert(sizeof(bbc_plane_commit_rec) == 8 && _Alignof(bbc_plane_commit_rec) == 4 && offsetof(bbc_plane_commit_rec, check) == 0 && offsetof(bbc_plane_commit_rec, _r) == 4, "bbc_plane_commit_rec");
typedef struct {
    uint32_t check;
    uint32_t outcome;
    uint32_t failed;
    uint32_t status;
} bbc_plane_committed_rec;
_Static_assert(sizeof(bbc_plane_committed_rec) == 16 && _Alignof(bbc_plane_committed_rec) == 4 && offsetof(bbc_plane_committed_rec, check) == 0 && offsetof(bbc_plane_committed_rec, outcome) == 4 && offsetof(bbc_plane_committed_rec, failed) == 8 && offsetof(bbc_plane_committed_rec, status) == 12, "bbc_plane_committed_rec");
typedef struct {
    uint32_t check;
    uint32_t status;
    uint64_t exp;
} bbc_plane_credential_ans;
_Static_assert(sizeof(bbc_plane_credential_ans) == 16 && _Alignof(bbc_plane_credential_ans) == 8 && offsetof(bbc_plane_credential_ans, check) == 0 && offsetof(bbc_plane_credential_ans, status) == 4 && offsetof(bbc_plane_credential_ans, exp) == 8, "bbc_plane_credential_ans");
typedef struct {
    uint32_t check;
    uint32_t flags;
} bbc_plane_credential_rec;
_Static_assert(sizeof(bbc_plane_credential_rec) == 8 && _Alignof(bbc_plane_credential_rec) == 4 && offsetof(bbc_plane_credential_rec, check) == 0 && offsetof(bbc_plane_credential_rec, flags) == 4, "bbc_plane_credential_rec");
typedef struct {
    uint64_t slot;
    uint32_t flags;
    uint32_t _r;
} bbc_plane_demux_rec;
_Static_assert(sizeof(bbc_plane_demux_rec) == 16 && _Alignof(bbc_plane_demux_rec) == 8 && offsetof(bbc_plane_demux_rec, slot) == 0 && offsetof(bbc_plane_demux_rec, flags) == 8 && offsetof(bbc_plane_demux_rec, _r) == 12, "bbc_plane_demux_rec");
typedef struct {
    uint64_t ttl_s;
    uint32_t flags;
    uint32_t _r;
} bbc_plane_detach_rec;
_Static_assert(sizeof(bbc_plane_detach_rec) == 16 && _Alignof(bbc_plane_detach_rec) == 8 && offsetof(bbc_plane_detach_rec, ttl_s) == 0 && offsetof(bbc_plane_detach_rec, flags) == 8 && offsetof(bbc_plane_detach_rec, _r) == 12, "bbc_plane_detach_rec");
typedef struct {
    uint64_t carrier;
} bbc_plane_emit_rec;
_Static_assert(sizeof(bbc_plane_emit_rec) == 8 && _Alignof(bbc_plane_emit_rec) == 8 && offsetof(bbc_plane_emit_rec, carrier) == 0, "bbc_plane_emit_rec");
typedef struct {
    uint32_t reason;
    uint32_t _r;
    uint64_t drain_remaining_ms;
} bbc_plane_ending_rec;
_Static_assert(sizeof(bbc_plane_ending_rec) == 16 && _Alignof(bbc_plane_ending_rec) == 8 && offsetof(bbc_plane_ending_rec, reason) == 0 && offsetof(bbc_plane_ending_rec, _r) == 4 && offsetof(bbc_plane_ending_rec, drain_remaining_ms) == 8, "bbc_plane_ending_rec");
typedef struct {
    uint32_t check;
    uint32_t granted;
} bbc_plane_entitle_ans;
_Static_assert(sizeof(bbc_plane_entitle_ans) == 8 && _Alignof(bbc_plane_entitle_ans) == 4 && offsetof(bbc_plane_entitle_ans, check) == 0 && offsetof(bbc_plane_entitle_ans, granted) == 4, "bbc_plane_entitle_ans");
typedef struct {
    uint32_t check;
    uint32_t _r;
} bbc_plane_entitle_rec;
_Static_assert(sizeof(bbc_plane_entitle_rec) == 8 && _Alignof(bbc_plane_entitle_rec) == 4 && offsetof(bbc_plane_entitle_rec, check) == 0 && offsetof(bbc_plane_entitle_rec, _r) == 4, "bbc_plane_entitle_rec");
typedef struct {
    uint32_t exchange;
    uint32_t flags;
    uint64_t stream;
} bbc_plane_ex_msg;
_Static_assert(sizeof(bbc_plane_ex_msg) == 16 && _Alignof(bbc_plane_ex_msg) == 8 && offsetof(bbc_plane_ex_msg, exchange) == 0 && offsetof(bbc_plane_ex_msg, flags) == 4 && offsetof(bbc_plane_ex_msg, stream) == 8, "bbc_plane_ex_msg");
typedef struct {
    uint32_t flags;
    uint32_t _r;
} bbc_plane_forward;
_Static_assert(sizeof(bbc_plane_forward) == 8 && _Alignof(bbc_plane_forward) == 4 && offsetof(bbc_plane_forward, flags) == 0 && offsetof(bbc_plane_forward, _r) == 4, "bbc_plane_forward");
typedef struct {
    uint32_t route;
    uint32_t own;
} bbc_plane_head_route_rec;
_Static_assert(sizeof(bbc_plane_head_route_rec) == 8 && _Alignof(bbc_plane_head_route_rec) == 4 && offsetof(bbc_plane_head_route_rec, route) == 0 && offsetof(bbc_plane_head_route_rec, own) == 4, "bbc_plane_head_route_rec");
typedef struct {
    uint32_t check;
    uint32_t flags;
    uint64_t ttl_s;
} bbc_plane_issue_rec;
_Static_assert(sizeof(bbc_plane_issue_rec) == 16 && _Alignof(bbc_plane_issue_rec) == 8 && offsetof(bbc_plane_issue_rec, check) == 0 && offsetof(bbc_plane_issue_rec, flags) == 4 && offsetof(bbc_plane_issue_rec, ttl_s) == 8, "bbc_plane_issue_rec");
typedef struct {
    uint32_t check;
    uint32_t status;
    uint64_t expires_at_s;
} bbc_plane_issued_rec;
_Static_assert(sizeof(bbc_plane_issued_rec) == 16 && _Alignof(bbc_plane_issued_rec) == 8 && offsetof(bbc_plane_issued_rec, check) == 0 && offsetof(bbc_plane_issued_rec, status) == 4 && offsetof(bbc_plane_issued_rec, expires_at_s) == 8, "bbc_plane_issued_rec");
typedef struct {
    uint32_t check;
    uint32_t verdict;
} bbc_plane_judge_ans;
_Static_assert(sizeof(bbc_plane_judge_ans) == 8 && _Alignof(bbc_plane_judge_ans) == 4 && offsetof(bbc_plane_judge_ans, check) == 0 && offsetof(bbc_plane_judge_ans, verdict) == 4, "bbc_plane_judge_ans");
typedef struct {
    uint32_t check;
    uint32_t class;
    uint32_t flags;
    uint32_t _r;
} bbc_plane_judge_rec;
_Static_assert(sizeof(bbc_plane_judge_rec) == 16 && _Alignof(bbc_plane_judge_rec) == 4 && offsetof(bbc_plane_judge_rec, check) == 0 && offsetof(bbc_plane_judge_rec, class) == 4 && offsetof(bbc_plane_judge_rec, flags) == 8 && offsetof(bbc_plane_judge_rec, _r) == 12, "bbc_plane_judge_rec");
typedef struct {
    uint32_t key;
    uint32_t flags;
} bbc_plane_key_decl_rec;
_Static_assert(sizeof(bbc_plane_key_decl_rec) == 8 && _Alignof(bbc_plane_key_decl_rec) == 4 && offsetof(bbc_plane_key_decl_rec, key) == 0 && offsetof(bbc_plane_key_decl_rec, flags) == 4, "bbc_plane_key_decl_rec");
typedef struct {
    uint32_t lookup;
    uint32_t key_len;
} bbc_plane_lookup_hit;
_Static_assert(sizeof(bbc_plane_lookup_hit) == 8 && _Alignof(bbc_plane_lookup_hit) == 4 && offsetof(bbc_plane_lookup_hit, lookup) == 0 && offsetof(bbc_plane_lookup_hit, key_len) == 4, "bbc_plane_lookup_hit");
typedef struct {
    uint32_t flags;
    uint32_t limit;
} bbc_plane_lookup_rec;
_Static_assert(sizeof(bbc_plane_lookup_rec) == 8 && _Alignof(bbc_plane_lookup_rec) == 4 && offsetof(bbc_plane_lookup_rec, flags) == 0 && offsetof(bbc_plane_lookup_rec, limit) == 4, "bbc_plane_lookup_rec");
typedef struct {
    uint64_t limit_micros;
    uint64_t remaining_micros;
    uint32_t warn_at_percent;
    uint32_t _r;
} bbc_plane_low_balance_rec;
_Static_assert(sizeof(bbc_plane_low_balance_rec) == 24 && _Alignof(bbc_plane_low_balance_rec) == 8 && offsetof(bbc_plane_low_balance_rec, limit_micros) == 0 && offsetof(bbc_plane_low_balance_rec, remaining_micros) == 8 && offsetof(bbc_plane_low_balance_rec, warn_at_percent) == 16 && offsetof(bbc_plane_low_balance_rec, _r) == 20, "bbc_plane_low_balance_rec");
typedef struct {
    uint32_t check;
    uint32_t status;
    uint32_t usable;
    uint32_t _r;
    uint64_t inflight;
    uint64_t trip_count;
} bbc_plane_member_set_ans;
_Static_assert(sizeof(bbc_plane_member_set_ans) == 32 && _Alignof(bbc_plane_member_set_ans) == 8 && offsetof(bbc_plane_member_set_ans, check) == 0 && offsetof(bbc_plane_member_set_ans, status) == 4 && offsetof(bbc_plane_member_set_ans, usable) == 8 && offsetof(bbc_plane_member_set_ans, _r) == 12 && offsetof(bbc_plane_member_set_ans, inflight) == 16 && offsetof(bbc_plane_member_set_ans, trip_count) == 24, "bbc_plane_member_set_ans");
typedef struct {
    uint32_t check;
    uint32_t _r;
} bbc_plane_member_set_rec;
_Static_assert(sizeof(bbc_plane_member_set_rec) == 8 && _Alignof(bbc_plane_member_set_rec) == 4 && offsetof(bbc_plane_member_set_rec, check) == 0 && offsetof(bbc_plane_member_set_rec, _r) == 4, "bbc_plane_member_set_rec");
typedef struct {
    uint32_t flags;
    uint32_t _r;
} bbc_plane_msg_rec;
_Static_assert(sizeof(bbc_plane_msg_rec) == 8 && _Alignof(bbc_plane_msg_rec) == 4 && offsetof(bbc_plane_msg_rec, flags) == 0 && offsetof(bbc_plane_msg_rec, _r) == 4, "bbc_plane_msg_rec");
typedef struct {
    uint32_t check;
    uint32_t status;
} bbc_plane_push_ans;
_Static_assert(sizeof(bbc_plane_push_ans) == 8 && _Alignof(bbc_plane_push_ans) == 4 && offsetof(bbc_plane_push_ans, check) == 0 && offsetof(bbc_plane_push_ans, status) == 4, "bbc_plane_push_ans");
typedef struct {
    uint64_t ttl_s;
} bbc_plane_push_rec;
_Static_assert(sizeof(bbc_plane_push_rec) == 8 && _Alignof(bbc_plane_push_rec) == 8 && offsetof(bbc_plane_push_rec, ttl_s) == 0, "bbc_plane_push_rec");
typedef struct {
    uint32_t check;
    uint32_t flags;
    uint64_t ttl_s;
} bbc_plane_push_target_rec;
_Static_assert(sizeof(bbc_plane_push_target_rec) == 16 && _Alignof(bbc_plane_push_target_rec) == 8 && offsetof(bbc_plane_push_target_rec, check) == 0 && offsetof(bbc_plane_push_target_rec, flags) == 4 && offsetof(bbc_plane_push_target_rec, ttl_s) == 8, "bbc_plane_push_target_rec");
typedef struct {
    uint32_t status;
    uint32_t code;
} bbc_plane_refusal_rec;
_Static_assert(sizeof(bbc_plane_refusal_rec) == 8 && _Alignof(bbc_plane_refusal_rec) == 4 && offsetof(bbc_plane_refusal_rec, status) == 0 && offsetof(bbc_plane_refusal_rec, code) == 4, "bbc_plane_refusal_rec");
typedef struct {
    uint32_t exchange;
    uint32_t flags;
} bbc_plane_rendezvous_rec;
_Static_assert(sizeof(bbc_plane_rendezvous_rec) == 8 && _Alignof(bbc_plane_rendezvous_rec) == 4 && offsetof(bbc_plane_rendezvous_rec, exchange) == 0 && offsetof(bbc_plane_rendezvous_rec, flags) == 4, "bbc_plane_rendezvous_rec");
typedef struct {
    uint64_t invocation;
    uint64_t generation;
    uint32_t route;
    uint32_t descriptor;
} bbc_plane_resource_echo_rec;
_Static_assert(sizeof(bbc_plane_resource_echo_rec) == 24 && _Alignof(bbc_plane_resource_echo_rec) == 8 && offsetof(bbc_plane_resource_echo_rec, invocation) == 0 && offsetof(bbc_plane_resource_echo_rec, generation) == 8 && offsetof(bbc_plane_resource_echo_rec, route) == 16 && offsetof(bbc_plane_resource_echo_rec, descriptor) == 20, "bbc_plane_resource_echo_rec");
typedef struct {
    uint32_t status;
    uint32_t flags;
} bbc_plane_respond;
_Static_assert(sizeof(bbc_plane_respond) == 8 && _Alignof(bbc_plane_respond) == 4 && offsetof(bbc_plane_respond, status) == 0 && offsetof(bbc_plane_respond, flags) == 4, "bbc_plane_respond");
typedef struct {
    uint32_t route;
    uint32_t class;
} bbc_plane_route_caller_rec;
_Static_assert(sizeof(bbc_plane_route_caller_rec) == 8 && _Alignof(bbc_plane_route_caller_rec) == 4 && offsetof(bbc_plane_route_caller_rec, route) == 0 && offsetof(bbc_plane_route_caller_rec, class) == 4, "bbc_plane_route_caller_rec");
typedef struct {
    uint32_t route;
    uint32_t _r;
} bbc_plane_route_header_rec;
_Static_assert(sizeof(bbc_plane_route_header_rec) == 8 && _Alignof(bbc_plane_route_header_rec) == 4 && offsetof(bbc_plane_route_header_rec, route) == 0 && offsetof(bbc_plane_route_header_rec, _r) == 4, "bbc_plane_route_header_rec");
typedef struct {
    uint32_t route;
    uint32_t accepts;
    uint32_t flags;
    uint32_t _r;
} bbc_plane_route_media_rec;
_Static_assert(sizeof(bbc_plane_route_media_rec) == 16 && _Alignof(bbc_plane_route_media_rec) == 4 && offsetof(bbc_plane_route_media_rec, route) == 0 && offsetof(bbc_plane_route_media_rec, accepts) == 4 && offsetof(bbc_plane_route_media_rec, flags) == 8 && offsetof(bbc_plane_route_media_rec, _r) == 12, "bbc_plane_route_media_rec");
typedef struct {
    uint32_t flags;
    uint32_t _r;
} bbc_plane_sight_rec;
_Static_assert(sizeof(bbc_plane_sight_rec) == 8 && _Alignof(bbc_plane_sight_rec) == 4 && offsetof(bbc_plane_sight_rec, flags) == 0 && offsetof(bbc_plane_sight_rec, _r) == 4, "bbc_plane_sight_rec");
typedef struct {
    uint32_t flags;
    uint32_t _r;
} bbc_plane_signal_rec;
_Static_assert(sizeof(bbc_plane_signal_rec) == 8 && _Alignof(bbc_plane_signal_rec) == 4 && offsetof(bbc_plane_signal_rec, flags) == 0 && offsetof(bbc_plane_signal_rec, _r) == 4, "bbc_plane_signal_rec");
typedef struct {
    uint32_t flags;
    uint32_t key_len;
    uint64_t ttl_s;
} bbc_plane_store_rec;
_Static_assert(sizeof(bbc_plane_store_rec) == 16 && _Alignof(bbc_plane_store_rec) == 8 && offsetof(bbc_plane_store_rec, flags) == 0 && offsetof(bbc_plane_store_rec, key_len) == 4 && offsetof(bbc_plane_store_rec, ttl_s) == 8, "bbc_plane_store_rec");
typedef struct {
    uint32_t kind;
    uint32_t line;
} bbc_plane_stream_kind_rec;
_Static_assert(sizeof(bbc_plane_stream_kind_rec) == 8 && _Alignof(bbc_plane_stream_kind_rec) == 4 && offsetof(bbc_plane_stream_kind_rec, kind) == 0 && offsetof(bbc_plane_stream_kind_rec, line) == 4, "bbc_plane_stream_kind_rec");
typedef struct {
    uint32_t check;
    uint32_t verdict;
} bbc_plane_trust_ans;
_Static_assert(sizeof(bbc_plane_trust_ans) == 8 && _Alignof(bbc_plane_trust_ans) == 4 && offsetof(bbc_plane_trust_ans, check) == 0 && offsetof(bbc_plane_trust_ans, verdict) == 4, "bbc_plane_trust_ans");
typedef struct {
    uint32_t verdict;
    uint32_t flags;
    uint32_t name_len;
    uint32_t _r;
} bbc_plane_trust_item_state;
_Static_assert(sizeof(bbc_plane_trust_item_state) == 16 && _Alignof(bbc_plane_trust_item_state) == 4 && offsetof(bbc_plane_trust_item_state, verdict) == 0 && offsetof(bbc_plane_trust_item_state, flags) == 4 && offsetof(bbc_plane_trust_item_state, name_len) == 8 && offsetof(bbc_plane_trust_item_state, _r) == 12, "bbc_plane_trust_item_state");
typedef struct {
    uint32_t check;
    uint32_t op;
} bbc_plane_trust_rec;
_Static_assert(sizeof(bbc_plane_trust_rec) == 8 && _Alignof(bbc_plane_trust_rec) == 4 && offsetof(bbc_plane_trust_rec, check) == 0 && offsetof(bbc_plane_trust_rec, op) == 4, "bbc_plane_trust_rec");
typedef struct {
    uint32_t carrier;
    uint32_t outbound;
} bbc_plane_up_carrier;
_Static_assert(sizeof(bbc_plane_up_carrier) == 8 && _Alignof(bbc_plane_up_carrier) == 4 && offsetof(bbc_plane_up_carrier, carrier) == 0 && offsetof(bbc_plane_up_carrier, outbound) == 4, "bbc_plane_up_carrier");
typedef struct {
    uint32_t exchange;
    uint32_t carrier;
    uint32_t outbound;
    uint32_t _r;
} bbc_plane_up_new;
_Static_assert(sizeof(bbc_plane_up_new) == 16 && _Alignof(bbc_plane_up_new) == 4 && offsetof(bbc_plane_up_new, exchange) == 0 && offsetof(bbc_plane_up_new, carrier) == 4 && offsetof(bbc_plane_up_new, outbound) == 8 && offsetof(bbc_plane_up_new, _r) == 12, "bbc_plane_up_new");
typedef struct {
    uint64_t mono_ns;
} bbc_plane_wake_at;
_Static_assert(sizeof(bbc_plane_wake_at) == 8 && _Alignof(bbc_plane_wake_at) == 8 && offsetof(bbc_plane_wake_at, mono_ns) == 0, "bbc_plane_wake_at");
typedef struct {
    uint32_t check;
    uint32_t status;
    uint32_t state;
    uint32_t _r;
} bbc_plane_work_ans;
_Static_assert(sizeof(bbc_plane_work_ans) == 16 && _Alignof(bbc_plane_work_ans) == 4 && offsetof(bbc_plane_work_ans, check) == 0 && offsetof(bbc_plane_work_ans, status) == 4 && offsetof(bbc_plane_work_ans, state) == 8 && offsetof(bbc_plane_work_ans, _r) == 12, "bbc_plane_work_ans");
typedef struct {
    uint32_t check;
    uint32_t op;
} bbc_plane_work_rec;
_Static_assert(sizeof(bbc_plane_work_rec) == 8 && _Alignof(bbc_plane_work_rec) == 4 && offsetof(bbc_plane_work_rec, check) == 0 && offsetof(bbc_plane_work_rec, op) == 4, "bbc_plane_work_rec");
#define BBC_PLANE_ABI ((uint32_t)1u)
#define BBC_PLANE_ADMIN_CARRIER_END ((uint32_t)0x4u)
#define BBC_PLANE_ADMIN_CATALOG ((uint32_t)0x1u)
#define BBC_PLANE_ADMIN_HYDRATE ((uint32_t)0x2u)
#define BBC_PLANE_ADMIN_PUSH_OUTCOME ((uint32_t)0x5u)
#define BBC_PLANE_ADMIN_TICK ((uint32_t)0x3u)
#define BBC_PLANE_ATT_DECLINE ((uint32_t)0x5u)
#define BBC_PLANE_ATT_HARD ((uint32_t)0x3u)
#define BBC_PLANE_ATT_OK ((uint32_t)0x1u)
#define BBC_PLANE_ATT_RELAY ((uint32_t)0x4u)
#define BBC_PLANE_ATT_RETRY ((uint32_t)0x2u)
#define BBC_PLANE_AUDIT_APPLIED ((uint32_t)0x1u)
#define BBC_PLANE_AUDIT_DEGRADED ((uint32_t)0x3u)
#define BBC_PLANE_AUDIT_REJECTED ((uint32_t)0x2u)
#define BBC_PLANE_CALLER_ANYONE ((uint32_t)0x2u)
#define BBC_PLANE_CALLER_HOLDER ((uint32_t)0x1u)
#define BBC_PLANE_CALLER_PUBLIC ((uint32_t)0x4u)
#define BBC_PLANE_CALLER_SIGNED ((uint32_t)0x3u)
#define BBC_PLANE_CALL_00_REQUEST "open;head=u32@0,u32@4,u32@8,u32@12,u64@16,u64@24;texts=4;blobs=pairs,bytes,bytes,bytes"
#define BBC_PLANE_CALL_01_UPSTREAM "on;head=u32@0,u32@4;texts=5;blobs=pairs,bytes"
#define BBC_PLANE_CALL_02_PIECE "on;head=u32@0,u32@4,u32@8;texts=0;blobs=bytes"
#define BBC_PLANE_CALL_03_END "end;head=;texts=0;blobs="
#define BBC_PLANE_CALL_04_REWRITE "on;head=;texts=0;blobs=bytes"
#define BBC_PLANE_CALL_05_RENDER "call;head=u32@0,u32@4,u32@8,u32@12,u64@16,u64@24,u32@32;texts=4;blobs=pairs,bytes,bytes,bytes"
#define BBC_PLANE_CALL_06_ADMIN "chain;head=u32@0;texts=0;blobs=bytes"
#define BBC_PLANE_CALL_07_PROBE "open;head=u32@0,u32@4;texts=5;blobs=pairs,bytes"
#define BBC_PLANE_CALL_08_DEMUX "call;head=;texts=1;blobs=bytes"
#define BBC_PLANE_CALL_09_SELECT_RESOURCES "call;head=u32@0,u32@4,u32@8,u32@12,u32@16,u64@24,u64@32;texts=4;blobs=pairs,bytes,bytes,bytes"
#define BBC_PLANE_CALL_10_CHANNEL "on;head=u32@0,u32@4;texts=5;blobs=pairs,bytes"
#define BBC_PLANE_CARRIER_DATAGRAM ((uint32_t)0x4u)
#define BBC_PLANE_CARRIER_DEFAULT ((uint32_t)0x0u)
#define BBC_PLANE_CARRIER_STDIO ((uint32_t)0x5u)
#define BBC_PLANE_CH_FRAME_NDJSON ((uint32_t)0x1u)
#define BBC_PLANE_CH_FRAME_NONE ((uint32_t)0x0u)
#define BBC_PLANE_CH_FRAME_SSE ((uint32_t)0x2u)
#define BBC_PLANE_CH_PER_CALLER ((uint32_t)0x1u)
#define BBC_PLANE_CH_SERIAL ((uint32_t)0x2u)
#define BBC_PLANE_DEST_ALLOWED ((uint32_t)0x0u)
#define BBC_PLANE_DEST_INTERNAL ((uint32_t)0x5u)
#define BBC_PLANE_DEST_METADATA ((uint32_t)0x3u)
#define BBC_PLANE_DEST_NO_ADDRESSES ((uint32_t)0x8u)
#define BBC_PLANE_DEST_NO_HOST ((uint32_t)0x2u)
#define BBC_PLANE_DEST_OBFUSCATED ((uint32_t)0x4u)
#define BBC_PLANE_DEST_PLAINTEXT ((uint32_t)0x6u)
#define BBC_PLANE_DEST_SCHEME ((uint32_t)0x1u)
#define BBC_PLANE_DEST_UNRESOLVABLE ((uint32_t)0x7u)
#define BBC_PLANE_DISTRUST_CHANGED ((uint32_t)0x5u)
#define BBC_PLANE_DISTRUST_NONE ((uint32_t)0x0u)
#define BBC_PLANE_DISTRUST_NOT_APPROVED ((uint32_t)0x4u)
#define BBC_PLANE_DISTRUST_QUARANTINED ((uint32_t)0x3u)
#define BBC_PLANE_DISTRUST_UNKNOWN ((uint32_t)0x1u)
#define BBC_PLANE_DISTRUST_UNKNOWN_ITEM ((uint32_t)0x6u)
#define BBC_PLANE_DISTRUST_UNSIGHTED ((uint32_t)0x2u)
#define BBC_PLANE_DX_BROADCAST ((uint32_t)0x4u)
#define BBC_PLANE_DX_FINAL ((uint32_t)0x8u)
#define BBC_PLANE_DX_OUTSTANDING ((uint32_t)0x2u)
#define BBC_PLANE_DX_RESIGHT ((uint32_t)0x1u)
#define BBC_PLANE_END_BUDGET_EXHAUSTED ((uint32_t)0x1u)
#define BBC_PLANE_END_DEADLINE ((uint32_t)0x4u)
#define BBC_PLANE_END_DRAINING ((uint32_t)0x2u)
#define BBC_PLANE_END_POLICY_BLOCKED ((uint32_t)0x5u)
#define BBC_PLANE_END_REVOKED ((uint32_t)0x3u)
#define BBC_PLANE_FACT_KEY_FIRST ((uint32_t)0x300u)
#define BBC_PLANE_FACT_KEY_LAST ((uint32_t)0x3FFu)
#define BBC_PLANE_FB_CHANNEL_OPEN ((uint64_t)0x10ull)
#define BBC_PLANE_FB_PROBES ((uint64_t)0x1ull)
#define BBC_PLANE_FB_RETIRED ((uint64_t)0x8ull)
#define BBC_PLANE_FB_TRIP_ONLY ((uint64_t)0x20ull)
#define BBC_PLANE_FC_AUTH ((uint32_t)0x2u)
#define BBC_PLANE_FC_BILLING ((uint32_t)0x5u)
#define BBC_PLANE_FC_CLIENT ((uint32_t)0x1u)
#define BBC_PLANE_FC_CONTENT_POLICY ((uint32_t)0xAu)
#define BBC_PLANE_FC_CONTEXT_LENGTH ((uint32_t)0x4u)
#define BBC_PLANE_FC_MEMBER_DOWN ((uint32_t)0xCu)
#define BBC_PLANE_FC_NONE ((uint32_t)0x0u)
#define BBC_PLANE_FC_OVERLOADED ((uint32_t)0x6u)
#define BBC_PLANE_FC_PROTOCOL ((uint32_t)0x9u)
#define BBC_PLANE_FC_RATE_LIMIT ((uint32_t)0x3u)
#define BBC_PLANE_FC_RETRY_ELSEWHERE ((uint32_t)0xBu)
#define BBC_PLANE_FC_SERVER ((uint32_t)0x7u)
#define BBC_PLANE_FC_TIMEOUT ((uint32_t)0x8u)
#define BBC_PLANE_FK_CORE_NAMED ((uint32_t)0x8u)
#define BBC_PLANE_FK_CORE_SERVED ((uint32_t)0x4u)
#define BBC_PLANE_FK_LABEL ((uint32_t)0x2u)
#define BBC_PLANE_FK_TEXT ((uint32_t)0x1u)
#define BBC_PLANE_FROM_CLIENT ((uint32_t)0x1u)
#define BBC_PLANE_FROM_CORE ((uint32_t)0x3u)
#define BBC_PLANE_FROM_UPSTREAM ((uint32_t)0x2u)
#define BBC_PLANE_FWD_STREAM ((uint32_t)0x1u)
#define BBC_PLANE_F_NAMED_UNIT ((uint32_t)0x207u)
#define BBC_PLANE_F_PROBE_OK ((uint32_t)0x20Bu)
#define BBC_PLANE_F_TRANSLATION_FROM ((uint32_t)0x20Cu)
#define BBC_PLANE_F_TRANSLATION_TO ((uint32_t)0x20Du)
#define BBC_PLANE_ISSUE_ONCE ((uint32_t)0x1u)
#define BBC_PLANE_JUDGE_REFUSE_PRIVATE ((uint32_t)0x2u)
#define BBC_PLANE_JUDGE_RESOLVE ((uint32_t)0x1u)
#define BBC_PLANE_KIND ((uint32_t)6u)
#define BBC_PLANE_LK_CALLER ((uint32_t)0x2u)
#define BBC_PLANE_LK_CHAIN ((uint32_t)0x4u)
#define BBC_PLANE_LK_PREFIX ((uint32_t)0x1u)
#define BBC_PLANE_LK_RETAIN ((uint32_t)0x8u)
#define BBC_PLANE_MAX_FANOUT ((uint32_t)0x1000u)
#define BBC_PLANE_MAX_ISSUED_RECORD ((uint64_t)0x10000ull)
#define BBC_PLANE_MSG_ASK ((uint32_t)0x8u)
#define BBC_PLANE_MSG_BINARY ((uint32_t)0x2u)
#define BBC_PLANE_MSG_FIN ((uint32_t)0x4u)
#define BBC_PLANE_MSG_FLUSH ((uint32_t)0x10u)
#define BBC_PLANE_MSG_PACED ((uint32_t)0x20u)
#define BBC_PLANE_MSG_TEXT ((uint32_t)0x1u)
#define BBC_PLANE_MS_MIRROR_ONLY ((uint32_t)0x2u)
#define BBC_PLANE_MS_REMOTE ((uint32_t)0x1u)
#define BBC_PLANE_M_ADMIN ((uint64_t)0x40ull)
#define BBC_PLANE_M_CHANNEL ((uint64_t)0x400ull)
#define BBC_PLANE_M_DEMUX ((uint64_t)0x100ull)
#define BBC_PLANE_M_END ((uint64_t)0x8ull)
#define BBC_PLANE_M_PIECE ((uint64_t)0x4ull)
#define BBC_PLANE_M_PROBE ((uint64_t)0x80ull)
#define BBC_PLANE_M_RENDER ((uint64_t)0x20ull)
#define BBC_PLANE_M_REQUEST ((uint64_t)0x1ull)
#define BBC_PLANE_M_REWRITE ((uint64_t)0x10ull)
#define BBC_PLANE_M_SELECT_RESOURCES ((uint64_t)0x200ull)
#define BBC_PLANE_M_UPSTREAM ((uint64_t)0x2ull)
#define BBC_PLANE_OUTBOUND_DEFAULT ((uint32_t)0x0u)
#define BBC_PLANE_OUTBOUND_NONE ((uint32_t)0x1u)
#define BBC_PLANE_PT_DELETE ((uint32_t)0x1u)
#define BBC_PLANE_PUSH_DELIVERED ((uint32_t)0x1u)
#define BBC_PLANE_PUSH_EXPIRED ((uint32_t)0x4u)
#define BBC_PLANE_PUSH_FAILED ((uint32_t)0x3u)
#define BBC_PLANE_PUSH_REFUSED ((uint32_t)0x2u)
#define BBC_PLANE_P_BINARY ((uint32_t)0x40u)
#define BBC_PLANE_P_BODY ((uint32_t)0x2u)
#define BBC_PLANE_P_CHANNEL ((uint32_t)0x200000u)
#define BBC_PLANE_P_CLIENT_GONE ((uint32_t)0x40000u)
#define BBC_PLANE_P_COMMITTED ((uint32_t)0x80000u)
#define BBC_PLANE_P_CONNECT ((uint32_t)0x10000u)
#define BBC_PLANE_P_CREDENTIAL ((uint32_t)0x40000000u)
#define BBC_PLANE_P_END ((uint32_t)0x4u)
#define BBC_PLANE_P_ENDING ((uint32_t)0x10000000u)
#define BBC_PLANE_P_ENTITLE ((uint32_t)0x800u)
#define BBC_PLANE_P_ERROR ((uint32_t)0x10u)
#define BBC_PLANE_P_EXHAUSTED ((uint32_t)0x800000u)
#define BBC_PLANE_P_FIN ((uint32_t)0x80u)
#define BBC_PLANE_P_HEAD ((uint32_t)0x1u)
#define BBC_PLANE_P_ISSUED ((uint32_t)0x4000000u)
#define BBC_PLANE_P_JUDGED ((uint32_t)0x2000000u)
#define BBC_PLANE_P_LOOKUP ((uint32_t)0x100u)
#define BBC_PLANE_P_LOW_BALANCE ((uint32_t)0x20000000u)
#define BBC_PLANE_P_MINTED ((uint32_t)0x4000u)
#define BBC_PLANE_P_OBSERVED ((uint32_t)0x400000u)
#define BBC_PLANE_P_PUSH ((uint32_t)0x80000000u)
#define BBC_PLANE_P_RENDEZVOUS ((uint32_t)0x1000u)
#define BBC_PLANE_P_RV_FAILED ((uint32_t)0x2000u)
#define BBC_PLANE_P_SET ((uint32_t)0x8000000u)
#define BBC_PLANE_P_SIGNAL ((uint32_t)0x20000u)
#define BBC_PLANE_P_SIGNED ((uint32_t)0x8000u)
#define BBC_PLANE_P_STORE_FAILED ((uint32_t)0x200u)
#define BBC_PLANE_P_TEXT ((uint32_t)0x20u)
#define BBC_PLANE_P_TIMER ((uint32_t)0x400u)
#define BBC_PLANE_P_TRAILERS ((uint32_t)0x8u)
#define BBC_PLANE_P_TRUST ((uint32_t)0x100000u)
#define BBC_PLANE_P_WORK ((uint32_t)0x1000000u)
#define BBC_PLANE_RENDER_CATALOG ((uint32_t)0x2u)
#define BBC_PLANE_RENDER_REFUSAL ((uint32_t)0x1u)
#define BBC_PLANE_REQUIRED ((uint64_t)0xFull)
#define BBC_PLANE_RESOURCE_INVENTORY ((uint32_t)0x1u)
#define BBC_PLANE_RESOURCE_SELECT ((uint32_t)0x2u)
#define BBC_PLANE_RETIRED "0x0107,0x0108,0x0109,0x0115,0x011D,0x011E,0x0121,0x0122,0x0126,0x0127,0x0128,0x0129,0x014F,0x0150,0x016E,0x016F,0x0172,0x0181,0x0186,0x0187,0x0188,0x0189,0x018A,0x018B,0x018C,0x018D,0x018E,0x019B,0x011F,0x0120,0x012A,0x012B,0x013B,0x013C,0x013D,0x013E,0x013F,0x0140,0x0141,0x0142,0x0143,0x0144,0x0145,0x0160,0x0161,0x0162,0x0163,0x0164,0x0198,0x01CC,0x0118,0x0202,0x013A,0x0183,0x01C8"
#define BBC_PLANE_RETIRED_VALUES {{"W_MODEL", ((uint32_t)0x100u)}, {"W_MAX_TOKENS", ((uint32_t)0x103u)}, {"W_CAPABILITY", ((uint32_t)0x102u)}, {"W_AFFINITY", ((uint32_t)0x105u)}, {"F_MEMBER", ((uint32_t)0x200u)}, {"F_TASK_ID", ((uint32_t)0x206u)}, {"F_UPSTREAM_REQUEST_ID", ((uint32_t)0x208u)}, {"F_UPSTREAM_STATUS", ((uint32_t)0x209u)}, {"UNIT_TOKENS", ((uint32_t)0x2u)}, {"SRC_ESTIMATED", ((uint32_t)0x2u)}, {"SRC_FLOOR", ((uint32_t)0x3u)}, {"FB_ATTEMPT_USAGE", ((uint32_t)0x2u)}, {"FB_PREPARED_ESTIMATES", ((uint32_t)0x4u)}, {"D_UPSTREAM_CARRIER", ((uint32_t)0x1CCu)}}
#define BBC_PLANE_RQ_AFFINITY ((uint32_t)0x4u)
#define BBC_PLANE_RQ_BODY_HELD ((uint32_t)0x10u)
#define BBC_PLANE_RQ_OUTPUT ((uint32_t)0x8u)
#define BBC_PLANE_RQ_PROJECT ((uint32_t)0x1u)
#define BBC_PLANE_RQ_RECOVERY ((uint32_t)0x2u)
#define BBC_PLANE_RUN_LIFETIME_MAX_S ((uint32_t)0x278D00u)
#define BBC_PLANE_RV_ACCEPT ((uint32_t)0x1u)
#define BBC_PLANE_RV_REMOTE ((uint32_t)0x2u)
#define BBC_PLANE_SESSION ((uint32_t)1u)
#define BBC_PLANE_SIGNED_ALGORITHM ((uint32_t)0x4u)
#define BBC_PLANE_SIGNED_CRITICAL ((uint32_t)0x5u)
#define BBC_PLANE_SIGNED_MALFORMED_HEADER ((uint32_t)0x3u)
#define BBC_PLANE_SIGNED_MALFORMED_ROOT ((uint32_t)0x8u)
#define BBC_PLANE_SIGNED_MALFORMED_SIGNATURE ((uint32_t)0x6u)
#define BBC_PLANE_SIGNED_NONE ((uint32_t)0x1u)
#define BBC_PLANE_SIGNED_NOT_BY_ROOT ((uint32_t)0x7u)
#define BBC_PLANE_SIGNED_TOO_MANY ((uint32_t)0x2u)
#define BBC_PLANE_SIGNED_VERIFIED ((uint32_t)0x0u)
#define BBC_PLANE_SK_CHANNEL ((uint32_t)0x2u)
#define BBC_PLANE_SK_MEDIA ((uint32_t)0x1u)
#define BBC_PLANE_STRUCT_ATTEMPT_REC "size=16;align=8;verdict:u32@0;class:u32@4;retry_after_s:u64@8"
#define BBC_PLANE_STRUCT_AUDIT_REC "size=8;align=4;verdict:u32@0;action_len:u32@4"
#define BBC_PLANE_STRUCT_CHAIN_STATE "size=24;align=8;lookup:u32@0;_r:u32@4;len:u64@8;broken_at:u64@16"
#define BBC_PLANE_STRUCT_CHAN_ATTACH "size=24;align=8;generation:u64@0;slot:u64@8;greet:u32@16;_r:u32@20"
#define BBC_PLANE_STRUCT_CHAN_REC "size=16;align=4;exchange:u32@0;carrier:u32@4;flags:u32@8;framing:u32@12"
#define BBC_PLANE_STRUCT_COMMITTED_REC "size=16;align=4;check:u32@0;outcome:u32@4;failed:u32@8;status:u32@12"
#define BBC_PLANE_STRUCT_COMMIT_REC "size=8;align=4;check:u32@0;_r:u32@4"
#define BBC_PLANE_STRUCT_CREDENTIAL_ANS "size=16;align=8;check:u32@0;status:u32@4;exp:u64@8"
#define BBC_PLANE_STRUCT_CREDENTIAL_REC "size=8;align=4;check:u32@0;flags:u32@4"
#define BBC_PLANE_STRUCT_DEMUX_REC "size=16;align=8;slot:u64@0;flags:u32@8;_r:u32@12"
#define BBC_PLANE_STRUCT_DETACH_REC "size=16;align=8;ttl_s:u64@0;flags:u32@8;_r:u32@12"
#define BBC_PLANE_STRUCT_EMIT_REC "size=8;align=8;carrier:u64@0"
#define BBC_PLANE_STRUCT_ENDING_REC "size=16;align=8;reason:u32@0;_r:u32@4;drain_remaining_ms:u64@8"
#define BBC_PLANE_STRUCT_ENTITLE_ANS "size=8;align=4;check:u32@0;granted:u32@4"
#define BBC_PLANE_STRUCT_ENTITLE_REC "size=8;align=4;check:u32@0;_r:u32@4"
#define BBC_PLANE_STRUCT_EX_MSG "size=16;align=8;exchange:u32@0;flags:u32@4;stream:u64@8"
#define BBC_PLANE_STRUCT_FORWARD "size=8;align=4;flags:u32@0;_r:u32@4"
#define BBC_PLANE_STRUCT_HEAD_ROUTE_REC "size=8;align=4;route:u32@0;own:u32@4"
#define BBC_PLANE_STRUCT_ISSUED_REC "size=16;align=8;check:u32@0;status:u32@4;expires_at_s:u64@8"
#define BBC_PLANE_STRUCT_ISSUE_REC "size=16;align=8;check:u32@0;flags:u32@4;ttl_s:u64@8"
#define BBC_PLANE_STRUCT_JUDGE_ANS "size=8;align=4;check:u32@0;verdict:u32@4"
#define BBC_PLANE_STRUCT_JUDGE_REC "size=16;align=4;check:u32@0;class:u32@4;flags:u32@8;_r:u32@12"
#define BBC_PLANE_STRUCT_KEY_DECL_REC "size=8;align=4;key:u32@0;flags:u32@4"
#define BBC_PLANE_STRUCT_LOOKUP_HIT "size=8;align=4;lookup:u32@0;key_len:u32@4"
#define BBC_PLANE_STRUCT_LOOKUP_REC "size=8;align=4;flags:u32@0;limit:u32@4"
#define BBC_PLANE_STRUCT_LOW_BALANCE_REC "size=24;align=8;limit_micros:u64@0;remaining_micros:u64@8;warn_at_percent:u32@16;_r:u32@20"
#define BBC_PLANE_STRUCT_MEMBER_SET_ANS "size=32;align=8;check:u32@0;status:u32@4;usable:u32@8;_r:u32@12;inflight:u64@16;trip_count:u64@24"
#define BBC_PLANE_STRUCT_MEMBER_SET_REC "size=8;align=4;check:u32@0;_r:u32@4"
#define BBC_PLANE_STRUCT_MSG_REC "size=8;align=4;flags:u32@0;_r:u32@4"
#define BBC_PLANE_STRUCT_PUSH_ANS "size=8;align=4;check:u32@0;status:u32@4"
#define BBC_PLANE_STRUCT_PUSH_REC "size=8;align=8;ttl_s:u64@0"
#define BBC_PLANE_STRUCT_PUSH_TARGET_REC "size=16;align=8;check:u32@0;flags:u32@4;ttl_s:u64@8"
#define BBC_PLANE_STRUCT_REFUSAL_REC "size=8;align=4;status:u32@0;code:u32@4"
#define BBC_PLANE_STRUCT_RENDEZVOUS_REC "size=8;align=4;exchange:u32@0;flags:u32@4"
#define BBC_PLANE_STRUCT_RESOURCE_ECHO_REC "size=24;align=8;invocation:u64@0;generation:u64@8;route:u32@16;descriptor:u32@20"
#define BBC_PLANE_STRUCT_RESPOND "size=8;align=4;status:u32@0;flags:u32@4"
#define BBC_PLANE_STRUCT_ROUTE_CALLER_REC "size=8;align=4;route:u32@0;class:u32@4"
#define BBC_PLANE_STRUCT_ROUTE_HEADER_REC "size=8;align=4;route:u32@0;_r:u32@4"
#define BBC_PLANE_STRUCT_ROUTE_MEDIA_REC "size=16;align=4;route:u32@0;accepts:u32@4;flags:u32@8;_r:u32@12"
#define BBC_PLANE_STRUCT_SIGHT_REC "size=8;align=4;flags:u32@0;_r:u32@4"
#define BBC_PLANE_STRUCT_SIGNAL_REC "size=8;align=4;flags:u32@0;_r:u32@4"
#define BBC_PLANE_STRUCT_STORE_REC "size=16;align=8;flags:u32@0;key_len:u32@4;ttl_s:u64@8"
#define BBC_PLANE_STRUCT_STREAM_KIND_REC "size=8;align=4;kind:u32@0;line:u32@4"
#define BBC_PLANE_STRUCT_TRUST_ANS "size=8;align=4;check:u32@0;verdict:u32@4"
#define BBC_PLANE_STRUCT_TRUST_ITEM_STATE "size=16;align=4;verdict:u32@0;flags:u32@4;name_len:u32@8;_r:u32@12"
#define BBC_PLANE_STRUCT_TRUST_REC "size=8;align=4;check:u32@0;op:u32@4"
#define BBC_PLANE_STRUCT_UP_CARRIER "size=8;align=4;carrier:u32@0;outbound:u32@4"
#define BBC_PLANE_STRUCT_UP_NEW "size=16;align=4;exchange:u32@0;carrier:u32@4;outbound:u32@8;_r:u32@12"
#define BBC_PLANE_STRUCT_WAKE_AT "size=8;align=8;mono_ns:u64@0"
#define BBC_PLANE_STRUCT_WORK_ANS "size=16;align=4;check:u32@0;status:u32@4;state:u32@8;_r:u32@12"
#define BBC_PLANE_STRUCT_WORK_REC "size=8;align=4;check:u32@0;op:u32@4"
#define BBC_PLANE_SVC_HOLD_BODY ((uint64_t)0x600000001ull)
#define BBC_PLANE_SVC_RELEASE_BODY ((uint64_t)0x600000002ull)
#define BBC_PLANE_TAG_AR_FROM ((uint16_t)0x01A0u)
#define BBC_PLANE_TAG_AR_INTO ((uint16_t)0x01A1u)
#define BBC_PLANE_TAG_ATTEMPT ((uint16_t)0x0138u)
#define BBC_PLANE_TAG_AUDIT ((uint16_t)0x0139u)
#define BBC_PLANE_TAG_BODY ((uint16_t)0x0101u)
#define BBC_PLANE_TAG_CAT_MEMBER ((uint16_t)0x0158u)
#define BBC_PLANE_TAG_CHAIN_STATE ((uint16_t)0x014Eu)
#define BBC_PLANE_TAG_CHANNEL ((uint16_t)0x0135u)
#define BBC_PLANE_TAG_CH_ATTACH ((uint16_t)0x0153u)
#define BBC_PLANE_TAG_CH_READY ((uint16_t)0x0136u)
#define BBC_PLANE_TAG_COMMIT ((uint16_t)0x012Cu)
#define BBC_PLANE_TAG_COMMITTED ((uint16_t)0x012Du)
#define BBC_PLANE_TAG_CONTENT ((uint16_t)0x015Cu)
#define BBC_PLANE_TAG_CREDENTIAL ((uint16_t)0x0179u)
#define BBC_PLANE_TAG_CREDENTIAL_ANS ((uint16_t)0x017Au)
#define BBC_PLANE_TAG_DELETE ((uint16_t)0x0110u)
#define BBC_PLANE_TAG_DEMUX ((uint16_t)0x0137u)
#define BBC_PLANE_TAG_DETACH ((uint16_t)0x0123u)
#define BBC_PLANE_TAG_D_ADMIN_OPENAPI ((uint16_t)0x0184u)
#define BBC_PLANE_TAG_D_ADOPTS_ROOT ((uint16_t)0x019Fu)
#define BBC_PLANE_TAG_D_CALLER_UPSTREAMS_PATH ((uint16_t)0x4001u)
#define BBC_PLANE_TAG_D_CHECKED_KIND ((uint16_t)0x019Du)
#define BBC_PLANE_TAG_D_CONTENT_TYPE ((uint16_t)0x01A7u)
#define BBC_PLANE_TAG_D_ENDING ((uint16_t)0x01B9u)
#define BBC_PLANE_TAG_D_FACT_KEY ((uint16_t)0x01A4u)
#define BBC_PLANE_TAG_D_GROUP_PATH ((uint16_t)0x4003u)
#define BBC_PLANE_TAG_D_HEAD_READ ((uint16_t)0x01CAu)
#define BBC_PLANE_TAG_D_HEAD_SPAN ((uint16_t)0x01ADu)
#define BBC_PLANE_TAG_D_HELD_PUSH ((uint16_t)0x01CEu)
#define BBC_PLANE_TAG_D_LEGACY_CLASS ((uint16_t)0x01A8u)
#define BBC_PLANE_TAG_D_METRIC_LABEL ((uint16_t)0x01B6u)
#define BBC_PLANE_TAG_D_MOUNT ((uint16_t)0x01B4u)
#define BBC_PLANE_TAG_D_OUTPUT_CONTENT_TYPE ((uint16_t)0x01B5u)
#define BBC_PLANE_TAG_D_PROJECT_KEY ((uint16_t)0x01A6u)
#define BBC_PLANE_TAG_D_PROTOCOL_AUTH ((uint16_t)0x01BDu)
#define BBC_PLANE_TAG_D_PROTOCOL_CALLER_CARRIER ((uint16_t)0x01CDu)
#define BBC_PLANE_TAG_D_PROVIDER_PROTOCOL ((uint16_t)0x01BCu)
#define BBC_PLANE_TAG_D_PROVIDER_SCHEMA ((uint16_t)0x0185u)
#define BBC_PLANE_TAG_D_PUBLIC_URL_PATH ((uint16_t)0x4000u)
#define BBC_PLANE_TAG_D_REFUSAL_ENVELOPE ((uint16_t)0x01A5u)
#define BBC_PLANE_TAG_D_REGISTRATION_DEFAULT_PROTOCOL ((uint16_t)0x01BBu)
#define BBC_PLANE_TAG_D_REQUIRES_SECTION ((uint16_t)0x01B2u)
#define BBC_PLANE_TAG_D_RETAIN_MAX ((uint16_t)0x01ACu)
#define BBC_PLANE_TAG_D_REWRITE_KEY ((uint16_t)0x01CFu)
#define BBC_PLANE_TAG_D_ROOT_TERM ((uint16_t)0x019Eu)
#define BBC_PLANE_TAG_D_ROUTE ((uint16_t)0x0180u)
#define BBC_PLANE_TAG_D_ROUTE_ADMISSION ((uint16_t)0x019Au)
#define BBC_PLANE_TAG_D_ROUTE_AUTH_PATH ((uint16_t)0x4004u)
#define BBC_PLANE_TAG_D_ROUTE_CALLER ((uint16_t)0x01A2u)
#define BBC_PLANE_TAG_D_ROUTE_CHARGES ((uint16_t)0x01B3u)
#define BBC_PLANE_TAG_D_ROUTE_EMPTY_WALK ((uint16_t)0x01BAu)
#define BBC_PLANE_TAG_D_ROUTE_ISSUES ((uint16_t)0x01CBu)
#define BBC_PLANE_TAG_D_ROUTE_MEDIA ((uint16_t)0x01C9u)
#define BBC_PLANE_TAG_D_ROUTE_RESOURCES ((uint16_t)0x0199u)
#define BBC_PLANE_TAG_D_ROUTE_SPAN ((uint16_t)0x01ABu)
#define BBC_PLANE_TAG_D_SESSION_CEILING_S ((uint16_t)0x019Cu)
#define BBC_PLANE_TAG_D_TICK_S ((uint16_t)0x0182u)
#define BBC_PLANE_TAG_D_UPSTREAM_PATH ((uint16_t)0x4002u)
#define BBC_PLANE_TAG_D_WANT_KEY ((uint16_t)0x01A3u)
#define BBC_PLANE_TAG_EMIT ((uint16_t)0x0149u)
#define BBC_PLANE_TAG_END ((uint16_t)0x0102u)
#define BBC_PLANE_TAG_ENTITLE ((uint16_t)0x0119u)
#define BBC_PLANE_TAG_ENTITLE_ANS ((uint16_t)0x011Au)
#define BBC_PLANE_TAG_EX_MSG ((uint16_t)0x011Cu)
#define BBC_PLANE_TAG_FINISH ((uint16_t)0x0125u)
#define BBC_PLANE_TAG_FORWARD ((uint16_t)0x0103u)
#define BBC_PLANE_TAG_HANDLE ((uint16_t)0x0165u)
#define BBC_PLANE_TAG_HS_FIELD ((uint16_t)0x01AEu)
#define BBC_PLANE_TAG_HS_PREFIX ((uint16_t)0x01AFu)
#define BBC_PLANE_TAG_HS_ROUTE ((uint16_t)0x01B1u)
#define BBC_PLANE_TAG_HS_SPAN ((uint16_t)0x01B0u)
#define BBC_PLANE_TAG_IR_RECORD ((uint16_t)0x0157u)
#define BBC_PLANE_TAG_IR_RESOURCE ((uint16_t)0x0156u)
#define BBC_PLANE_TAG_I_ISSUED ((uint16_t)0x0155u)
#define BBC_PLANE_TAG_I_ISSUE_FOR_RESOURCE ((uint16_t)0x0154u)
#define BBC_PLANE_TAG_JUDGE ((uint16_t)0x0151u)
#define BBC_PLANE_TAG_JUDGE_ANS ((uint16_t)0x0152u)
#define BBC_PLANE_TAG_LG_CLASS ((uint16_t)0x01AAu)
#define BBC_PLANE_TAG_LG_FROM ((uint16_t)0x01A9u)
#define BBC_PLANE_TAG_LOOKUP ((uint16_t)0x010Du)
#define BBC_PLANE_TAG_LOOKUP_HIT ((uint16_t)0x010Eu)
#define BBC_PLANE_TAG_MEMBER_SET_HEALTH ((uint16_t)0x0174u)
#define BBC_PLANE_TAG_MEMBER_SET_HEALTH_ANS ((uint16_t)0x0175u)
#define BBC_PLANE_TAG_ML_SLOT ((uint16_t)0x01B7u)
#define BBC_PLANE_TAG_ML_WORD ((uint16_t)0x01B8u)
#define BBC_PLANE_TAG_MSG ((uint16_t)0x010Bu)
#define BBC_PLANE_TAG_OUTPUT ((uint16_t)0x0176u)
#define BBC_PLANE_TAG_OUTPUT_UNREAD ((uint16_t)0x0177u)
#define BBC_PLANE_TAG_PROJECT_FIELD ((uint16_t)0x015Bu)
#define BBC_PLANE_TAG_PUSH ((uint16_t)0x0111u)
#define BBC_PLANE_TAG_PUSH_REF ((uint16_t)0x0167u)
#define BBC_PLANE_TAG_PUSH_TARGET ((uint16_t)0x0200u)
#define BBC_PLANE_TAG_PUSH_TRUST ((uint16_t)0x0166u)
#define BBC_PLANE_TAG_PUSH_URL ((uint16_t)0x0112u)
#define BBC_PLANE_TAG_REFUSAL ((uint16_t)0x0114u)
#define BBC_PLANE_TAG_RENDEZVOUS ((uint16_t)0x011Bu)
#define BBC_PLANE_TAG_RESOURCE_DESCRIPTOR ((uint16_t)0x0169u)
#define BBC_PLANE_TAG_RESOURCE_ECHO ((uint16_t)0x0171u)
#define BBC_PLANE_TAG_RESOURCE_ENTRY ((uint16_t)0x0168u)
#define BBC_PLANE_TAG_RESOURCE_FORWARD ((uint16_t)0x016Cu)
#define BBC_PLANE_TAG_RESOURCE_GROUP ((uint16_t)0x017Bu)
#define BBC_PLANE_TAG_RESOURCE_KIND ((uint16_t)0x016Au)
#define BBC_PLANE_TAG_RESOURCE_MEMBER ((uint16_t)0x0173u)
#define BBC_PLANE_TAG_RESOURCE_PROTOCOL ((uint16_t)0x017Cu)
#define BBC_PLANE_TAG_RESOURCE_SELECTED ((uint16_t)0x0170u)
#define BBC_PLANE_TAG_RESOURCE_UPSTREAM ((uint16_t)0x016Du)
#define BBC_PLANE_TAG_RESOURCE_UPSTREAM_NAME ((uint16_t)0x017Du)
#define BBC_PLANE_TAG_RESOURCE_VALUE ((uint16_t)0x016Bu)
#define BBC_PLANE_TAG_RESPOND ((uint16_t)0x0100u)
#define BBC_PLANE_TAG_RF_CONNECT_URL ((uint16_t)0x015Au)
#define BBC_PLANE_TAG_RUN_USAGE ((uint16_t)0x0201u)
#define BBC_PLANE_TAG_RU_EVIDENCE ((uint16_t)0x0203u)
#define BBC_PLANE_TAG_SIGHT ((uint16_t)0x012Eu)
#define BBC_PLANE_TAG_SIGNAL ((uint16_t)0x0124u)
#define BBC_PLANE_TAG_STORE ((uint16_t)0x010Fu)
#define BBC_PLANE_TAG_STREAM_KIND ((uint16_t)0x017Eu)
#define BBC_PLANE_TAG_TRAILERS ((uint16_t)0x0148u)
#define BBC_PLANE_TAG_TRUST ((uint16_t)0x012Fu)
#define BBC_PLANE_TAG_TRUST_ANS ((uint16_t)0x0130u)
#define BBC_PLANE_TAG_TR_CATALOG ((uint16_t)0x0133u)
#define BBC_PLANE_TAG_TR_ITEM ((uint16_t)0x0132u)
#define BBC_PLANE_TAG_TR_ITEM_STATE ((uint16_t)0x0134u)
#define BBC_PLANE_TAG_TR_PARTY ((uint16_t)0x0131u)
#define BBC_PLANE_TAG_TR_PAYLOAD ((uint16_t)0x0146u)
#define BBC_PLANE_TAG_TR_SIGNATURES ((uint16_t)0x0147u)
#define BBC_PLANE_TAG_T_PROTOCOL ((uint16_t)0x0159u)
#define BBC_PLANE_TAG_UP_BODY ((uint16_t)0x0104u)
#define BBC_PLANE_TAG_UP_CARRIER ((uint16_t)0x0116u)
#define BBC_PLANE_TAG_UP_CUT ((uint16_t)0x0106u)
#define BBC_PLANE_TAG_UP_END ((uint16_t)0x0105u)
#define BBC_PLANE_TAG_UP_MSG ((uint16_t)0x010Cu)
#define BBC_PLANE_TAG_UP_NEW ((uint16_t)0x010Au)
#define BBC_PLANE_TAG_UP_OPEN ((uint16_t)0x0178u)
#define BBC_PLANE_TAG_UP_SCOPE ((uint16_t)0x0117u)
#define BBC_PLANE_TAG_WAKE_AT ((uint16_t)0x0113u)
#define BBC_PLANE_TAG_WK_LIFETIME ((uint16_t)0x0204u)
#define BBC_PLANE_TAG_WK_REF ((uint16_t)0x014Du)
#define BBC_PLANE_TAG_WK_TARGET ((uint16_t)0x014Cu)
#define BBC_PLANE_TAG_WORK ((uint16_t)0x014Au)
#define BBC_PLANE_TAG_WORK_ANS ((uint16_t)0x014Bu)
#define BBC_PLANE_TGT_CALLER_OWNED ((uint32_t)0x2u)
#define BBC_PLANE_TGT_SIGHT ((uint32_t)0x1u)
#define BBC_PLANE_TRUST_SERVES ((uint32_t)0x1u)
#define BBC_PLANE_TRUST_STATE ((uint32_t)0x2u)
#define BBC_PLANE_TRUST_VERIFY ((uint32_t)0x3u)
#define BBC_PLANE_TS_APPROVED ((uint32_t)0x1u)
#define BBC_PLANE_TS_SIGHTED ((uint32_t)0x2u)
#define BBC_PLANE_USES_CONVERSATION "vocab.conversation1"
#define BBC_PLANE_USES_HEAD "vocab.head1"
#define BBC_PLANE_USES_IDENTITY "vocab.identity1"
#define BBC_PLANE_USES_ROUTE "vocab.route1"
#define BBC_PLANE_WORK_FIND ((uint32_t)0x2u)
#define BBC_PLANE_WORK_LIVE ((uint32_t)0x1u)
#define BBC_PLANE_WORK_OPEN ((uint32_t)0x1u)
#define BBC_PLANE_WORK_SETTLE ((uint32_t)0x3u)
#define BBC_PLANE_WORK_SETTLED ((uint32_t)0x2u)
#define BBC_PLANE_W_MEMBER ((uint32_t)0x106u)
#define BBC_PLANE_W_NEEDS ((uint32_t)0x107u)
#define BBC_PLANE_W_SIGHT ((uint32_t)0x109u)
#define BBC_PLANE_W_STICKY ((uint32_t)0x108u)
#define BBC_PLANE_W_STREAM ((uint32_t)0x101u)
#define BBC_PLANE_W_UPSTREAM ((uint32_t)0x104u)
