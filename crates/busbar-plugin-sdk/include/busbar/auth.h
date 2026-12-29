typedef struct {
    uint32_t place;
    uint32_t flags;
} bbc_auth_carrier_rec;
_Static_assert(sizeof(bbc_auth_carrier_rec) == 8 && _Alignof(bbc_auth_carrier_rec) == 4 && offsetof(bbc_auth_carrier_rec, place) == 0 && offsetof(bbc_auth_carrier_rec, flags) == 4, "bbc_auth_carrier_rec");
typedef struct {
    uint32_t flags;
    uint32_t _r;
} bbc_auth_frame_rec;
_Static_assert(sizeof(bbc_auth_frame_rec) == 8 && _Alignof(bbc_auth_frame_rec) == 4 && offsetof(bbc_auth_frame_rec, flags) == 0 && offsetof(bbc_auth_frame_rec, _r) == 4, "bbc_auth_frame_rec");
typedef struct {
    uint32_t id_len;
    uint32_t secret_len;
} bbc_auth_issued_shape_rec;
_Static_assert(sizeof(bbc_auth_issued_shape_rec) == 8 && _Alignof(bbc_auth_issued_shape_rec) == 4 && offsetof(bbc_auth_issued_shape_rec, id_len) == 0 && offsetof(bbc_auth_issued_shape_rec, secret_len) == 4, "bbc_auth_issued_shape_rec");
typedef struct {
    uint64_t ttl_s;
} bbc_auth_replay_rec;
_Static_assert(sizeof(bbc_auth_replay_rec) == 8 && _Alignof(bbc_auth_replay_rec) == 8 && offsetof(bbc_auth_replay_rec, ttl_s) == 0, "bbc_auth_replay_rec");
typedef struct {
    uint32_t methods;
    uint32_t flags;
} bbc_auth_serve_public_rec;
_Static_assert(sizeof(bbc_auth_serve_public_rec) == 8 && _Alignof(bbc_auth_serve_public_rec) == 4 && offsetof(bbc_auth_serve_public_rec, methods) == 0 && offsetof(bbc_auth_serve_public_rec, flags) == 4, "bbc_auth_serve_public_rec");
#define BBC_AUTH_ABI ((uint32_t)3u)
#define BBC_AUTH_AUTHORIZATION_ENDPOINT_MAX ((uint32_t)0x800u)
#define BBC_AUTH_BAD_CREDENTIAL ((uint32_t)0x101u)
#define BBC_AUTH_CALL_00_VERIFY "call;head=u32@0,u32@4,u64@8;texts=5;blobs=pairs,bytes,bytes,bytes"
#define BBC_AUTH_CALL_01_LOGIN "chain;head=u32@0;texts=0;blobs=bytes"
#define BBC_AUTH_CALL_02_OUTBOUND "chain;head=;texts=0;blobs=bytes"
#define BBC_AUTH_CALL_03_REFRESH "chain;head=;texts=0;blobs="
#define BBC_AUTH_CALL_04_SERVE "chain;head=;texts=0;blobs=bytes"
#define BBC_AUTH_CALL_05_FRAME "chain;head=;texts=0;blobs=bytes"
#define BBC_AUTH_CALL_06_VERIFY_IO "chain;head=;texts=0;blobs=bytes"
#define BBC_AUTH_CF_COOKIE ((uint32_t)0x3u)
#define BBC_AUTH_CF_HEADER ((uint32_t)0x1u)
#define BBC_AUTH_CF_PROOF ((uint32_t)0x1u)
#define BBC_AUTH_CF_QUERY ((uint32_t)0x2u)
#define BBC_AUTH_EXPIRED ((uint32_t)0x102u)
#define BBC_AUTH_FB_LOGIN_CREDENTIAL ((uint64_t)0x20ull)
#define BBC_AUTH_FB_LOGIN_REDIRECT ((uint64_t)0x10ull)
#define BBC_AUTH_FB_NEEDS_BODY ((uint64_t)0x1ull)
#define BBC_AUTH_FB_NEEDS_BODY_HASH ((uint64_t)0x2ull)
#define BBC_AUTH_FB_OPERATOR ((uint64_t)0x4ull)
#define BBC_AUTH_FB_PASSTHROUGH ((uint64_t)0x8ull)
#define BBC_AUTH_FB_PROVISION ((uint64_t)0x40ull)
#define BBC_AUTH_FRAME_LAST ((uint32_t)0x1u)
#define BBC_AUTH_F_CACHE_S ((uint32_t)0x100u)
#define BBC_AUTH_F_EXPIRES_AT_S ((uint32_t)0x101u)
#define BBC_AUTH_F_MIN_VALID_S ((uint32_t)0x104u)
#define BBC_AUTH_F_NEXT_REFRESH_S ((uint32_t)0x102u)
#define BBC_AUTH_F_NOW_S ((uint32_t)0x103u)
#define BBC_AUTH_KEYS_STALE ((uint32_t)0x104u)
#define BBC_AUTH_KIND ((uint32_t)3u)
#define BBC_AUTH_LOGIN_BEGIN ((uint32_t)0x1u)
#define BBC_AUTH_LOGIN_COMPLETE ((uint32_t)0x2u)
#define BBC_AUTH_LOGIN_CREDENTIAL ((uint32_t)0x3u)
#define BBC_AUTH_M_FRAME ((uint64_t)0x20ull)
#define BBC_AUTH_M_LOGIN ((uint64_t)0x2ull)
#define BBC_AUTH_M_OUTBOUND ((uint64_t)0x4ull)
#define BBC_AUTH_M_REFRESH ((uint64_t)0x8ull)
#define BBC_AUTH_M_SERVE ((uint64_t)0x10ull)
#define BBC_AUTH_M_VERIFY ((uint64_t)0x1ull)
#define BBC_AUTH_M_VERIFY_IO ((uint64_t)0x40ull)
#define BBC_AUTH_NOT_MINE ((uint32_t)0x100u)
#define BBC_AUTH_REQUIRED ((uint64_t)0x0ull)
#define BBC_AUTH_REQ_ISSUED_LOOKED_UP ((uint32_t)0x1u)
#define BBC_AUTH_RETIRED "0x0100,0x0101,0x0102,0x0129,0x012B,0x0180"
#define BBC_AUTH_SECURITY_CHECK ((uint32_t)0x103u)
#define BBC_AUTH_SESSION ((uint32_t)0u)
#define BBC_AUTH_SP_WELL_KNOWN ((uint32_t)0x1u)
#define BBC_AUTH_START_FACTS {((uint16_t)0x010Fu)}
#define BBC_AUTH_STRUCT_CARRIER_REC "size=8;align=4;place:u32@0;flags:u32@4"
#define BBC_AUTH_STRUCT_FRAME_REC "size=8;align=4;flags:u32@0;_r:u32@4"
#define BBC_AUTH_STRUCT_ISSUED_SHAPE_REC "size=8;align=4;id_len:u32@0;secret_len:u32@4"
#define BBC_AUTH_STRUCT_REPLAY_REC "size=8;align=8;ttl_s:u64@0"
#define BBC_AUTH_STRUCT_SERVE_PUBLIC_REC "size=8;align=4;methods:u32@0;flags:u32@4"
#define BBC_AUTH_STYLE_CALLER ((uint64_t)0x2ull)
#define BBC_AUTH_STYLE_FRAME ((uint64_t)0x8ull)
#define BBC_AUTH_STYLE_PER_REQUEST ((uint64_t)0x4ull)
#define BBC_AUTH_STYLE_SCOPE ((uint64_t)0x1ull)
#define BBC_AUTH_TAG_AUTHORIZATION_ENDPOINT ((uint16_t)0x010Fu)
#define BBC_AUTH_TAG_CHAIN_SEED ((uint16_t)0x010Eu)
#define BBC_AUTH_TAG_DC_FIELD ((uint16_t)0x0188u)
#define BBC_AUTH_TAG_DC_SCHEME ((uint16_t)0x0189u)
#define BBC_AUTH_TAG_D_BODY_MAX ((uint16_t)0x0185u)
#define BBC_AUTH_TAG_D_CARRIER ((uint16_t)0x0187u)
#define BBC_AUTH_TAG_D_CHALLENGE ((uint16_t)0x0186u)
#define BBC_AUTH_TAG_D_ISSUED_KIND ((uint16_t)0x0181u)
#define BBC_AUTH_TAG_D_ISSUED_SHAPE ((uint16_t)0x0183u)
#define BBC_AUTH_TAG_D_JUDGE_CREDENTIAL ((uint16_t)0x018Cu)
#define BBC_AUTH_TAG_D_OUTBOUND_STYLE ((uint16_t)0x0182u)
#define BBC_AUTH_TAG_D_RESPONDER ((uint16_t)0x018Du)
#define BBC_AUTH_TAG_D_SERVE_PUBLIC ((uint16_t)0x018Au)
#define BBC_AUTH_TAG_D_STYLE_FLAGS ((uint16_t)0x0184u)
#define BBC_AUTH_TAG_D_STYLE_SCHEMA ((uint16_t)0x018Bu)
#define BBC_AUTH_TAG_FR_CHAIN ((uint16_t)0x0137u)
#define BBC_AUTH_TAG_FR_CHAIN_NEXT ((uint16_t)0x0144u)
#define BBC_AUTH_TAG_FR_HEAD ((uint16_t)0x0138u)
#define BBC_AUTH_TAG_FR_OUT ((uint16_t)0x0143u)
#define BBC_AUTH_TAG_FR_PAYLOAD ((uint16_t)0x0136u)
#define BBC_AUTH_TAG_GRANT ((uint16_t)0x010Au)
#define BBC_AUTH_TAG_GRANT_UPDATE ((uint16_t)0x0109u)
#define BBC_AUTH_TAG_ISSUED_WANTED ((uint16_t)0x0108u)
#define BBC_AUTH_TAG_L_CALLBACK_QUERY ((uint16_t)0x0123u)
#define BBC_AUTH_TAG_L_CONNECT ((uint16_t)0x0127u)
#define BBC_AUTH_TAG_L_NONCE ((uint16_t)0x012Au)
#define BBC_AUTH_TAG_L_PASSWORD ((uint16_t)0x0126u)
#define BBC_AUTH_TAG_L_REDIRECT_URI ((uint16_t)0x0121u)
#define BBC_AUTH_TAG_L_RETURN_TO ((uint16_t)0x0120u)
#define BBC_AUTH_TAG_L_SCOPE ((uint16_t)0x0128u)
#define BBC_AUTH_TAG_L_STATE ((uint16_t)0x0124u)
#define BBC_AUTH_TAG_L_STATE_KEY ((uint16_t)0x0122u)
#define BBC_AUTH_TAG_L_USERNAME ((uint16_t)0x0125u)
#define BBC_AUTH_TAG_O_BODY_SHA256 ((uint16_t)0x0132u)
#define BBC_AUTH_TAG_O_CALLER_CRED ((uint16_t)0x0133u)
#define BBC_AUTH_TAG_O_CALLER_GRANT ((uint16_t)0x0135u)
#define BBC_AUTH_TAG_O_METHOD ((uint16_t)0x0130u)
#define BBC_AUTH_TAG_O_SCOPE ((uint16_t)0x0134u)
#define BBC_AUTH_TAG_O_URL ((uint16_t)0x0131u)
#define BBC_AUTH_TAG_Q_AUTHORITY ((uint16_t)0x0117u)
#define BBC_AUTH_TAG_Q_BODY ((uint16_t)0x0115u)
#define BBC_AUTH_TAG_Q_CLIENT ((uint16_t)0x0118u)
#define BBC_AUTH_TAG_Q_ISSUED ((uint16_t)0x0116u)
#define BBC_AUTH_TAG_Q_METHOD ((uint16_t)0x0110u)
#define BBC_AUTH_TAG_Q_PATH ((uint16_t)0x0111u)
#define BBC_AUTH_TAG_Q_PEER ((uint16_t)0x0113u)
#define BBC_AUTH_TAG_Q_QUERY ((uint16_t)0x0112u)
#define BBC_AUTH_TAG_Q_TLS_CERT ((uint16_t)0x0114u)
#define BBC_AUTH_TAG_REDIRECT ((uint16_t)0x0104u)
#define BBC_AUTH_TAG_REPLAY ((uint16_t)0x010Bu)
#define BBC_AUTH_TAG_RSP_FIELD ((uint16_t)0x010Cu)
#define BBC_AUTH_TAG_RSP_STATUS ((uint16_t)0x010Du)
#define BBC_AUTH_TAG_SET_HEADER ((uint16_t)0x0106u)
#define BBC_AUTH_TAG_SET_QUERY ((uint16_t)0x0107u)
#define BBC_AUTH_TAG_STATE ((uint16_t)0x0105u)
#define BBC_AUTH_TAG_STRIP ((uint16_t)0x0103u)
#define BBC_AUTH_TAG_SV_BODY ((uint16_t)0x0142u)
#define BBC_AUTH_TAG_SV_HEADER ((uint16_t)0x0141u)
#define BBC_AUTH_TAG_SV_STATUS ((uint16_t)0x0140u)
#define BBC_AUTH_TAG_V_FIELD ((uint16_t)0x011Bu)
#define BBC_AUTH_TAG_V_METHOD ((uint16_t)0x0119u)
#define BBC_AUTH_TAG_V_URL ((uint16_t)0x011Au)
#define BBC_AUTH_USES_IDENTITY "vocab.identity1"
#define BBC_AUTH_VF_AUDIENCE ((uint32_t)0x105u)
#define BBC_AUTH_VF_BOUND ((uint32_t)0x106u)
#define BBC_AUTH_VF_LIVE_UNTIL ((uint32_t)0x107u)
