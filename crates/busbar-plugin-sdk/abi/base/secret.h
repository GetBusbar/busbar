typedef struct {
    uint32_t role;
    uint32_t flags;
} bbc_secret_sugar_rec;
_Static_assert(sizeof(bbc_secret_sugar_rec) == 8 && _Alignof(bbc_secret_sugar_rec) == 4 && offsetof(bbc_secret_sugar_rec, role) == 0 && offsetof(bbc_secret_sugar_rec, flags) == 4, "bbc_secret_sugar_rec");
#define BBC_SECRET_ABI ((uint32_t)2u)
#define BBC_SECRET_CALL_00_RESOLVE "chain;head=;texts=0;blobs=bytes"
#define BBC_SECRET_F_LEASE_S ((uint32_t)0x100u)
#define BBC_SECRET_KIND ((uint32_t)2u)
#define BBC_SECRET_M_RESOLVE ((uint64_t)0x1ull)
#define BBC_SECRET_REQUIRED ((uint64_t)0x1ull)
#define BBC_SECRET_RETIRED ""
#define BBC_SECRET_SESSION ((uint32_t)0u)
#define BBC_SECRET_STRUCT_SUGAR_REC "size=8;align=4;role:u32@0;flags:u32@4"
#define BBC_SECRET_SUGAR_ALIAS ((uint32_t)0x1u)
#define BBC_SECRET_SUGAR_ROLE_FILL ((uint32_t)0x1u)
#define BBC_SECRET_SUGAR_ROLE_NONE ((uint32_t)0x0u)
#define BBC_SECRET_SUGAR_ROLE_PATH ((uint32_t)0x2u)
#define BBC_SECRET_TAG_D_REF_SCHEMA ((uint16_t)0x0181u)
#define BBC_SECRET_TAG_D_RESOLVES_OFFLINE ((uint16_t)0x0182u)
#define BBC_SECRET_TAG_D_SUGAR ((uint16_t)0x0180u)
#define BBC_SECRET_TAG_VALUE ((uint16_t)0x0100u)
