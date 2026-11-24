/* SPDX-License-Identifier: Apache-2.0
 * Copyright (C) 2026 Busbar Inc and contributors */
/* C-ERROR-RECORDS' C arm (ABI-MIN3-INTERFACE §7.8, §14; owner W1-A13): a host written against busbar_plugin.h
 * that drives the fixture out of process and prints what it saw, one line each, for the Rust side to compare
 * with the Rust shim's bytes and arguments:
 *   log <level> <error> <msg hex>              every log call, in order
 *   describe <status> <answer hex>
 *   numbered <status> <zeroed|residue> <answer hex>   residue = a byte past the answer is not zero
 * Its grow moves to a larger zeroed block and wipes the old one, as the host does (I11). */
#include <stdio.h>
#include <stdlib.h>
#include "busbar_plugin.h"

const bb_plugin *busbar_plugin(void);

static void hex(const uint8_t *p, size_t n) {
    for (size_t i = 0; i < n; i++) printf("%02x", p[i]);
}
static uint64_t zero(const void *ctx) { (void)ctx; return 0; }
static bb_crypto_ret no_crypto(const void *ctx) {
    (void)ctx;
    bb_crypto_ret r = {2 /* INVALID */, 0, {NULL, 0}};
    return r;
}
static bb_crypto_ret random_(const void *ctx, size_t len) { (void)len; return no_crypto(ctx); }
static bb_crypto_ret crypto(const void *ctx, const bb_crypto_req *req) { (void)req; return no_crypto(ctx); }
static void log_(const void *ctx, uint32_t level, uint32_t error, bb_str msg) {
    (void)ctx;
    printf("log %u %u ", (unsigned)level, (unsigned)error);
    hex(msg.ptr, msg.len);
    printf("\n");
}
static uint32_t log_level(const void *ctx) { (void)ctx; return BB_LOG_TRACE; }
static bool grow(const void *ctx, bb_raw_out *o, size_t need) {
    (void)ctx;
    if (need > SIZE_MAX - o->len) return false;
    size_t cap = o->len + need > 2 * o->cap ? o->len + need : 2 * o->cap;
    uint8_t *b = calloc(cap, 1);
    if (!b) return false;
    memcpy(b, o->ptr, o->len);
    memset(o->ptr, 0, o->cap);
    free(o->ptr);
    o->ptr = b;
    o->cap = cap;
    return true;
}
static bb_deployment_id deployment(const void *ctx) {
    (void)ctx;
    bb_deployment_id d = {{0}};
    return d;
}
static bb_status service(const void *ctx, uint64_t id, const bb_call *call, bb_raw_out *out) {
    (void)ctx;
    (void)id;
    (void)call;
    (void)out;
    return BB_FAULT; /* a secret's open never calls it */
}

static bb_raw_out fresh(size_t cap) {
    bb_raw_out o = {calloc(cap, 1), 0, cap};
    if (!o.ptr) exit(2);
    return o;
}

int main(void) {
    const bb_host host = {sizeof(bb_host), 9, NULL, zero, zero, random_, crypto, log_, log_level, grow, deployment, service};
    const bb_plugin *p = busbar_plugin();
    /* FFI-ARGS-PAIRS-UNSOUND: bb_call_pairs reads only a blob the host marked a pair list (bit i of pairs). */
    {
        const bb_pair list[1] = {{{(const uint8_t *)"accept", 6}, {(const uint8_t *)"*/*", 3}}};
        const bb_bytes lent[2] = {{(const uint8_t *)list, sizeof list}, {(const uint8_t *)list, sizeof list}};
        const bb_call marked = {0, 0, {NULL, 0}, {NULL, 0}, {lent, 2}, 1u};
        const bb_pair *got = NULL;
        size_t n = 0;
        if (!bb_call_pairs(&marked, 0, &got, &n) || n != 1 || got != list) return 6;
        if (bb_call_pairs(&marked, 1, &got, &n) || bb_call_pairs(&marked, 2, &got, &n)) return 6;
    }
    bb_raw_out o = fresh(16); /* small, so describe grows */
    const bb_call none = {0, 0, {NULL, 0}, {NULL, 0}, {NULL, 0}, 0};
    bb_status s = p->describe(NULL, &host, &none, &o);
    printf("describe %u ", (unsigned)s);
    hex(o.ptr, o.len);
    printf("\n");
    free(o.ptr);

    o = fresh(4096);
    bb_bytes config = {(const uint8_t *)"{}", 2};
    uint32_t flags = 0;
    const bb_call opening = {0, 0, {(const uint8_t *)&flags, sizeof flags}, {NULL, 0}, {&config, 1}, 0};
    if (p->entries != BB_SECRET_ENTRIES || p->size != sizeof(bb_plugin)) return 5;
    if (p->open(NULL, &host, &opening, &o) != BB_OK || o.len != sizeof(bb_rec_head) + sizeof(bb_instance_rec)) return 3;
    bb_instance_rec inst;
    memcpy(&inst, o.ptr + sizeof(bb_rec_head), sizeof inst);
    free(o.ptr);

    o = fresh(4096);
        bb_bytes reference = {(const uint8_t *)"{\"name\":\"numbered\"}", 19};
    const bb_call resolving = {0, 0, {NULL, 0}, {NULL, 0}, {&reference, 1}, 0};
    s = p->table[0]((const void *)(uintptr_t)inst.inst, &host, &resolving, &o);
    bool zeroed = true;
    for (size_t i = o.len; i < o.cap; i++) zeroed = zeroed && !o.ptr[i];
    printf("numbered %u %s ", (unsigned)s, zeroed ? "zeroed" : "residue");
    hex(o.ptr, o.len);
    printf("\n");
    free(o.ptr);
    return p->close((const void *)(uintptr_t)inst.inst) == BB_OK ? 0 : 4;
}
