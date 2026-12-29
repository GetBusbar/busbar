typedef struct {
    uint32_t how;
    uint32_t _r;
} bbc_transport_close_rec;
_Static_assert(sizeof(bbc_transport_close_rec) == 8 && _Alignof(bbc_transport_close_rec) == 4 && offsetof(bbc_transport_close_rec, how) == 0 && offsetof(bbc_transport_close_rec, _r) == 4, "bbc_transport_close_rec");
typedef struct {
    uint32_t path;
    uint32_t profile;
} bbc_transport_keying_rec;
_Static_assert(sizeof(bbc_transport_keying_rec) == 8 && _Alignof(bbc_transport_keying_rec) == 4 && offsetof(bbc_transport_keying_rec, path) == 0 && offsetof(bbc_transport_keying_rec, profile) == 4, "bbc_transport_keying_rec");
typedef struct {
    uint32_t path;
    uint32_t flags;
} bbc_transport_path_rec;
_Static_assert(sizeof(bbc_transport_path_rec) == 8 && _Alignof(bbc_transport_path_rec) == 4 && offsetof(bbc_transport_path_rec, path) == 0 && offsetof(bbc_transport_path_rec, flags) == 4, "bbc_transport_path_rec");
typedef struct {
    uint32_t path;
    uint32_t from;
} bbc_transport_path_req_rec;
_Static_assert(sizeof(bbc_transport_path_req_rec) == 8 && _Alignof(bbc_transport_path_req_rec) == 4 && offsetof(bbc_transport_path_req_rec, path) == 0 && offsetof(bbc_transport_path_req_rec, from) == 4, "bbc_transport_path_req_rec");
typedef struct {
    uint32_t default_port;
    uint32_t flags;
} bbc_transport_scheme_rec;
_Static_assert(sizeof(bbc_transport_scheme_rec) == 8 && _Alignof(bbc_transport_scheme_rec) == 4 && offsetof(bbc_transport_scheme_rec, default_port) == 0 && offsetof(bbc_transport_scheme_rec, flags) == 4, "bbc_transport_scheme_rec");
typedef struct {
    uint32_t path;
    uint32_t role;
    uint32_t alg;
    uint32_t digest_len;
} bbc_transport_secure_rec;
_Static_assert(sizeof(bbc_transport_secure_rec) == 16 && _Alignof(bbc_transport_secure_rec) == 4 && offsetof(bbc_transport_secure_rec, path) == 0 && offsetof(bbc_transport_secure_rec, role) == 4 && offsetof(bbc_transport_secure_rec, alg) == 8 && offsetof(bbc_transport_secure_rec, digest_len) == 12, "bbc_transport_secure_rec");
typedef struct {
    uint32_t path;
    uint32_t flags;
} bbc_transport_send_to;
_Static_assert(sizeof(bbc_transport_send_to) == 8 && _Alignof(bbc_transport_send_to) == 4 && offsetof(bbc_transport_send_to, path) == 0 && offsetof(bbc_transport_send_to, flags) == 4, "bbc_transport_send_to");
typedef struct {
    uint32_t flags;
    uint32_t stream_window;
    uint32_t conn_window;
    uint32_t _r;
} bbc_transport_session_rec;
_Static_assert(sizeof(bbc_transport_session_rec) == 16 && _Alignof(bbc_transport_session_rec) == 4 && offsetof(bbc_transport_session_rec, flags) == 0 && offsetof(bbc_transport_session_rec, stream_window) == 4 && offsetof(bbc_transport_session_rec, conn_window) == 8 && offsetof(bbc_transport_session_rec, _r) == 12, "bbc_transport_session_rec");
typedef struct {
    uint64_t stream;
    uint32_t flags;
    uint32_t _r;
} bbc_transport_stream_body;
_Static_assert(sizeof(bbc_transport_stream_body) == 16 && _Alignof(bbc_transport_stream_body) == 8 && offsetof(bbc_transport_stream_body, stream) == 0 && offsetof(bbc_transport_stream_body, flags) == 8 && offsetof(bbc_transport_stream_body, _r) == 12, "bbc_transport_stream_body");
typedef struct {
    uint64_t stream;
} bbc_transport_stream_flow;
_Static_assert(sizeof(bbc_transport_stream_flow) == 8 && _Alignof(bbc_transport_stream_flow) == 8 && offsetof(bbc_transport_stream_flow, stream) == 0, "bbc_transport_stream_flow");
typedef struct {
    uint64_t stream;
    uint32_t flags;
    uint32_t _r;
} bbc_transport_stream_head;
_Static_assert(sizeof(bbc_transport_stream_head) == 16 && _Alignof(bbc_transport_stream_head) == 8 && offsetof(bbc_transport_stream_head, stream) == 0 && offsetof(bbc_transport_stream_head, flags) == 8 && offsetof(bbc_transport_stream_head, _r) == 12, "bbc_transport_stream_head");
typedef struct {
    uint64_t stream;
    uint32_t code;
    uint32_t flags;
} bbc_transport_stream_reset;
_Static_assert(sizeof(bbc_transport_stream_reset) == 16 && _Alignof(bbc_transport_stream_reset) == 8 && offsetof(bbc_transport_stream_reset, stream) == 0 && offsetof(bbc_transport_stream_reset, code) == 8 && offsetof(bbc_transport_stream_reset, flags) == 12, "bbc_transport_stream_reset");
typedef struct {
    uint64_t mono_ns;
} bbc_transport_wake_at;
_Static_assert(sizeof(bbc_transport_wake_at) == 8 && _Alignof(bbc_transport_wake_at) == 8 && offsetof(bbc_transport_wake_at, mono_ns) == 0, "bbc_transport_wake_at");
typedef struct {
    uint64_t stream;
    uint32_t how;
    uint32_t arg;
} bbc_transport_wire_end;
_Static_assert(sizeof(bbc_transport_wire_end) == 16 && _Alignof(bbc_transport_wire_end) == 8 && offsetof(bbc_transport_wire_end, stream) == 0 && offsetof(bbc_transport_wire_end, how) == 8 && offsetof(bbc_transport_wire_end, arg) == 12, "bbc_transport_wire_end");
typedef struct {
    uint64_t stream;
    uint32_t class;
    uint32_t _r;
} bbc_transport_wire_part;
_Static_assert(sizeof(bbc_transport_wire_part) == 16 && _Alignof(bbc_transport_wire_part) == 8 && offsetof(bbc_transport_wire_part, stream) == 0 && offsetof(bbc_transport_wire_part, class) == 8 && offsetof(bbc_transport_wire_part, _r) == 12, "bbc_transport_wire_part");
typedef struct {
    uint64_t stream;
    uint32_t slot;
    uint32_t offset;
    uint32_t len;
    uint32_t _r;
} bbc_transport_wire_sealed;
_Static_assert(sizeof(bbc_transport_wire_sealed) == 24 && _Alignof(bbc_transport_wire_sealed) == 8 && offsetof(bbc_transport_wire_sealed, stream) == 0 && offsetof(bbc_transport_wire_sealed, slot) == 8 && offsetof(bbc_transport_wire_sealed, offset) == 12 && offsetof(bbc_transport_wire_sealed, len) == 16 && offsetof(bbc_transport_wire_sealed, _r) == 20, "bbc_transport_wire_sealed");
#define BBC_TRANSPORT_ABI ((uint32_t)1u)
#define BBC_TRANSPORT_CALL_00_BEGIN "open;head=u32@0,u32@4,u64@8;texts=5;blobs=bytes,bytes,bytes"
#define BBC_TRANSPORT_CALL_01_INGEST "on;head=;texts=0;blobs=bytes"
#define BBC_TRANSPORT_CALL_02_EMIT "on;head=u64@0,u32@8,u32@12,u64@16;texts=0;blobs=rest"
#define BBC_TRANSPORT_CALL_03_TIMER "on;head=;texts=0;blobs="
#define BBC_TRANSPORT_CALL_04_DATAGRAM "on;head=u32@0,u32@4;texts=0;blobs=bytes"
#define BBC_TRANSPORT_CALL_05_EVENT "on;head=u32@0;texts=0;blobs=bytes"
#define BBC_TRANSPORT_CALL_06_OFFER "call;head=u32@0;texts=0;blobs="
#define BBC_TRANSPORT_CLOSE_ABORT ((uint32_t)0x2u)
#define BBC_TRANSPORT_CLOSE_GRACEFUL ((uint32_t)0x1u)
#define BBC_TRANSPORT_CONN_ACCEPT ((uint32_t)0x1u)
#define BBC_TRANSPORT_CONN_DIAL ((uint32_t)0x2u)
#define BBC_TRANSPORT_CONN_UPGRADED ((uint32_t)0x4u)
#define BBC_TRANSPORT_CR_DRAIN ((uint32_t)0x2u)
#define BBC_TRANSPORT_CR_NORMAL ((uint32_t)0x0u)
#define BBC_TRANSPORT_CR_REVOKED ((uint32_t)0x4u)
#define BBC_TRANSPORT_CR_TIMEOUT ((uint32_t)0x5u)
#define BBC_TRANSPORT_DG_SECURED ((uint32_t)0x1u)
#define BBC_TRANSPORT_DTLS_CLIENT ((uint32_t)0x1u)
#define BBC_TRANSPORT_DTLS_SERVER ((uint32_t)0x2u)
#define BBC_TRANSPORT_END_FAILED ((uint32_t)0x3u)
#define BBC_TRANSPORT_END_FLUSH ((uint32_t)0x1u)
#define BBC_TRANSPORT_END_NO_BODY ((uint32_t)0x1u)
#define BBC_TRANSPORT_END_SHUTDOWN ((uint32_t)0x2u)
#define BBC_TRANSPORT_EV_KEYING ((uint32_t)0x2u)
#define BBC_TRANSPORT_EV_PATH ((uint32_t)0x1u)
#define BBC_TRANSPORT_EV_RENDEZVOUS ((uint32_t)0x3u)
#define BBC_TRANSPORT_E_BODY ((uint32_t)0x2u)
#define BBC_TRANSPORT_E_CLOSE ((uint32_t)0x40u)
#define BBC_TRANSPORT_E_CONSUMED ((uint32_t)0x80u)
#define BBC_TRANSPORT_E_END ((uint32_t)0x8u)
#define BBC_TRANSPORT_E_FLUSH ((uint32_t)0x200u)
#define BBC_TRANSPORT_E_HEAD ((uint32_t)0x1u)
#define BBC_TRANSPORT_E_IDLE ((uint32_t)0x100u)
#define BBC_TRANSPORT_E_PACED ((uint32_t)0x400u)
#define BBC_TRANSPORT_E_REFUSE ((uint32_t)0x20u)
#define BBC_TRANSPORT_E_REFUSE_HEAD_SENT ((uint32_t)0x10000u)
#define BBC_TRANSPORT_E_RESET ((uint32_t)0x10u)
#define BBC_TRANSPORT_E_TOGETHER ((uint32_t)0xFu)
#define BBC_TRANSPORT_E_TRAILERS ((uint32_t)0x4u)
#define BBC_TRANSPORT_FB_CLIENT ((uint64_t)0x2ull)
#define BBC_TRANSPORT_FB_DATAGRAM ((uint64_t)0x4ull)
#define BBC_TRANSPORT_FB_RETIRED ((uint64_t)0x8ull)
#define BBC_TRANSPORT_FB_SERVER ((uint64_t)0x1ull)
#define BBC_TRANSPORT_FP_SHA256 ((uint32_t)0x1u)
#define BBC_TRANSPORT_FP_SHA384 ((uint32_t)0x2u)
#define BBC_TRANSPORT_FP_SHA512 ((uint32_t)0x3u)
#define BBC_TRANSPORT_KIND ((uint32_t)7u)
#define BBC_TRANSPORT_MSG_BINARY ((uint32_t)0x2u)
#define BBC_TRANSPORT_MSG_FIN ((uint32_t)0x4u)
#define BBC_TRANSPORT_MSG_TEXT ((uint32_t)0x1u)
#define BBC_TRANSPORT_M_BEGIN ((uint64_t)0x1ull)
#define BBC_TRANSPORT_M_DATAGRAM ((uint64_t)0x10ull)
#define BBC_TRANSPORT_M_EMIT ((uint64_t)0x4ull)
#define BBC_TRANSPORT_M_EVENT ((uint64_t)0x20ull)
#define BBC_TRANSPORT_M_INGEST ((uint64_t)0x2ull)
#define BBC_TRANSPORT_M_OFFER ((uint64_t)0x40ull)
#define BBC_TRANSPORT_M_TIMER ((uint64_t)0x8ull)
#define BBC_TRANSPORT_PATH_BOUND ((uint32_t)0x4u)
#define BBC_TRANSPORT_PATH_DENIED ((uint32_t)0x20u)
#define BBC_TRANSPORT_PATH_GONE ((uint32_t)0x2u)
#define BBC_TRANSPORT_PATH_NEW ((uint32_t)0x1u)
#define BBC_TRANSPORT_PATH_REJECTED ((uint32_t)0x10u)
#define BBC_TRANSPORT_PATH_VERIFIED ((uint32_t)0x8u)
#define BBC_TRANSPORT_REQUIRED ((uint64_t)0x1ull)
#define BBC_TRANSPORT_RESET_NOT_PROCESSED ((uint32_t)0x1u)
#define BBC_TRANSPORT_RESET_STALLED ((uint32_t)0xFFFF0001u)
#define BBC_TRANSPORT_RETIRED "0x0100,0x010B,0x010C,0x0110,0x0111,0x0180"
#define BBC_TRANSPORT_ROLE_CLIENT ((uint32_t)0x2u)
#define BBC_TRANSPORT_ROLE_DATAGRAM ((uint32_t)0x3u)
#define BBC_TRANSPORT_ROLE_SERVER ((uint32_t)0x1u)
#define BBC_TRANSPORT_SCH_DATAGRAM ((uint32_t)0x2u)
#define BBC_TRANSPORT_SCH_TLS ((uint32_t)0x1u)
#define BBC_TRANSPORT_SESSION ((uint32_t)1u)
#define BBC_TRANSPORT_SH_END_STREAM ((uint32_t)0x1u)
#define BBC_TRANSPORT_STRUCT_CLOSE_REC "size=8;align=4;how:u32@0;_r:u32@4"
#define BBC_TRANSPORT_STRUCT_KEYING_REC "size=8;align=4;path:u32@0;profile:u32@4"
#define BBC_TRANSPORT_STRUCT_PATH_REC "size=8;align=4;path:u32@0;flags:u32@4"
#define BBC_TRANSPORT_STRUCT_PATH_REQ_REC "size=8;align=4;path:u32@0;from:u32@4"
#define BBC_TRANSPORT_STRUCT_SCHEME_REC "size=8;align=4;default_port:u32@0;flags:u32@4"
#define BBC_TRANSPORT_STRUCT_SECURE_REC "size=16;align=4;path:u32@0;role:u32@4;alg:u32@8;digest_len:u32@12"
#define BBC_TRANSPORT_STRUCT_SEND_TO "size=8;align=4;path:u32@0;flags:u32@4"
#define BBC_TRANSPORT_STRUCT_SESSION_REC "size=16;align=4;flags:u32@0;stream_window:u32@4;conn_window:u32@8;_r:u32@12"
#define BBC_TRANSPORT_STRUCT_STREAM_BODY "size=16;align=8;stream:u64@0;flags:u32@8;_r:u32@12"
#define BBC_TRANSPORT_STRUCT_STREAM_FLOW "size=8;align=8;stream:u64@0"
#define BBC_TRANSPORT_STRUCT_STREAM_HEAD "size=16;align=8;stream:u64@0;flags:u32@8;_r:u32@12"
#define BBC_TRANSPORT_STRUCT_STREAM_RESET "size=16;align=8;stream:u64@0;code:u32@8;flags:u32@12"
#define BBC_TRANSPORT_STRUCT_WAKE_AT "size=8;align=8;mono_ns:u64@0"
#define BBC_TRANSPORT_STRUCT_WIRE_END "size=16;align=8;stream:u64@0;how:u32@8;arg:u32@12"
#define BBC_TRANSPORT_STRUCT_WIRE_PART "size=16;align=8;stream:u64@0;class:u32@8;_r:u32@12"
#define BBC_TRANSPORT_STRUCT_WIRE_SEALED "size=24;align=8;stream:u64@0;slot:u32@8;offset:u32@12;len:u32@16;_r:u32@20"
#define BBC_TRANSPORT_S_MULTIPLEX ((uint32_t)0x1u)
#define BBC_TRANSPORT_TAG_ALPN ((uint16_t)0x0114u)
#define BBC_TRANSPORT_TAG_CLOSE ((uint16_t)0x0101u)
#define BBC_TRANSPORT_TAG_D_FLUSH ((uint16_t)0x0188u)
#define BBC_TRANSPORT_TAG_D_IDLE ((uint16_t)0x0187u)
#define BBC_TRANSPORT_TAG_D_LISTENER_SLOT ((uint16_t)0x0182u)
#define BBC_TRANSPORT_TAG_D_MESSAGES ((uint16_t)0x0185u)
#define BBC_TRANSPORT_TAG_D_OWNED_HEAD ((uint16_t)0x0186u)
#define BBC_TRANSPORT_TAG_D_PACED ((uint16_t)0x0189u)
#define BBC_TRANSPORT_TAG_D_PROTOCOL ((uint16_t)0x0181u)
#define BBC_TRANSPORT_TAG_D_SCHEME ((uint16_t)0x0183u)
#define BBC_TRANSPORT_TAG_D_UPGRADE_WORD ((uint16_t)0x0184u)
#define BBC_TRANSPORT_TAG_EVENT_KEYING ((uint16_t)0x0118u)
#define BBC_TRANSPORT_TAG_EVENT_PATH ((uint16_t)0x0117u)
#define BBC_TRANSPORT_TAG_LEFTOVER ((uint16_t)0x0104u)
#define BBC_TRANSPORT_TAG_NO_NEW_STREAMS ((uint16_t)0x011Eu)
#define BBC_TRANSPORT_TAG_PATH_BIND ((uint16_t)0x0112u)
#define BBC_TRANSPORT_TAG_PATH_PROVEN ((uint16_t)0x0120u)
#define BBC_TRANSPORT_TAG_PATH_REBIND ((uint16_t)0x0113u)
#define BBC_TRANSPORT_TAG_PATH_TARGET ((uint16_t)0x011Fu)
#define BBC_TRANSPORT_TAG_RENDEZVOUS ((uint16_t)0x010Fu)
#define BBC_TRANSPORT_TAG_SECURE ((uint16_t)0x010Eu)
#define BBC_TRANSPORT_TAG_SEND_TO ((uint16_t)0x010Du)
#define BBC_TRANSPORT_TAG_SESSION ((uint16_t)0x011Cu)
#define BBC_TRANSPORT_TAG_STREAM_BODY ((uint16_t)0x0106u)
#define BBC_TRANSPORT_TAG_STREAM_BUSY ((uint16_t)0x011Du)
#define BBC_TRANSPORT_TAG_STREAM_END ((uint16_t)0x0107u)
#define BBC_TRANSPORT_TAG_STREAM_FULL ((uint16_t)0x0115u)
#define BBC_TRANSPORT_TAG_STREAM_HEAD ((uint16_t)0x0105u)
#define BBC_TRANSPORT_TAG_STREAM_OPENED ((uint16_t)0x010Au)
#define BBC_TRANSPORT_TAG_STREAM_RESET ((uint16_t)0x0108u)
#define BBC_TRANSPORT_TAG_STREAM_TRAILERS ((uint16_t)0x0109u)
#define BBC_TRANSPORT_TAG_STREAM_WRITABLE ((uint16_t)0x0116u)
#define BBC_TRANSPORT_TAG_TAKEN ((uint16_t)0x0121u)
#define BBC_TRANSPORT_TAG_UPGRADE ((uint16_t)0x0103u)
#define BBC_TRANSPORT_TAG_WAKE_AT ((uint16_t)0x0102u)
#define BBC_TRANSPORT_TAG_WIRE_END ((uint16_t)0x011Au)
#define BBC_TRANSPORT_TAG_WIRE_PART ((uint16_t)0x0119u)
#define BBC_TRANSPORT_TAG_WIRE_SEALED ((uint16_t)0x011Bu)
#define BBC_TRANSPORT_USES_HEAD "vocab.head1"
#define BBC_TRANSPORT_WIRE_CONTROL ((uint32_t)0x1u)
#define BBC_TRANSPORT_WIRE_PAYLOAD ((uint32_t)0x2u)
