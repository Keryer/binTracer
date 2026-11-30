#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

typedef struct {
    int magic;
    int padding;
    int len;
    int flags;
} M2Ctx;

typedef int (*m2_cb_t)(int);

static volatile int g_m2_hole = 0;
int g_shared_cmd = 0;

__attribute__((noinline))
void sink_consume_m2(int val) {
    g_m2_hole += val;
}

/* 1. Upward caller chain: caller_top -> caller_mid -> leaf_sink_fn */
__attribute__((noinline))
void leaf_sink_fn(int val) {
    sink_consume_m2(val);
}

__attribute__((noinline))
void caller_mid(int x) {
    leaf_sink_fn(x + 1);
}

__attribute__((noinline))
void caller_top(void) {
    const char *s = getenv("M2_TOP");
    if (s) {
        caller_mid(atoi(s));
    }
}

/* 2. Context-sensitive callee return (must NOT leak unrelated_caller_noise) */
__attribute__((noinline))
int shared_transform(int v) {
    return v + 10;
}

__attribute__((noinline))
void unrelated_caller_noise(void) {
    int r = shared_transform(999);
    sink_consume_m2(r);
}

__attribute__((noinline))
void case_callee_return(void) {
    const char *s = getenv("M2_RET");
    int x = s ? atoi(s) : 0;
    int y = shared_transform(x);
    sink_consume_m2(y);
}

/* 3. Out-parameter callee */
__attribute__((noinline))
void write_out_val(int *out, int v) {
    *out = v;
}

__attribute__((noinline))
void case_callee_outparam(void) {
    int res = 0;
    const char *s = getenv("M2_OUT");
    write_out_val(&res, s ? atoi(s) : 0);
    sink_consume_m2(res);
}

/* 4. Cross-function struct pointer field */
__attribute__((noinline))
void fill_ctx_len(M2Ctx *ctx, int val) {
    ctx->len = val;
}

__attribute__((noinline))
void case_struct_ptr_cross_func(M2Ctx *ctx) {
    const char *s = getenv("M2_CTX");
    fill_ctx_len(ctx, s ? atoi(s) : 0);
    sink_consume_m2(ctx->len);
}

/* 5. Cross-function global variable write discovery */
__attribute__((noinline))
void init_global_from_env(void) {
    const char *s = getenv("M2_GLOB");
    if (s) {
        g_shared_cmd = atoi(s);
    }
}

__attribute__((noinline))
int read_global_unused(void) {
    return g_shared_cmd + 7;
}

__attribute__((noinline))
void case_global_cross_func(void) {
    sink_consume_m2(g_shared_cmd);
}

/* 6. Recursive callee cycle termination */
__attribute__((noinline))
int rec_sum(int n) {
    if (n <= 0) {
        return 0;
    }
    return n + rec_sum(n - 1);
}

__attribute__((noinline))
void case_recursive_callee(int n) {
    int r = rec_sum(n);
    sink_consume_m2(r);
}

/* 7. Indirect call resolved by Agent Oracle */
__attribute__((noinline))
int cb_taint_passthrough(int x) {
    return x + 1;
}

__attribute__((noinline))
void case_icall_with_oracle(m2_cb_t cb) {
    const char *s = getenv("M2_CB");
    int arg = s ? atoi(s) : 0;
    int res = cb(arg);
    sink_consume_m2(res);
}

int main(int argc, char **argv) {
    M2Ctx ctx = {1, 0, 0, 0};
    caller_top();
    unrelated_caller_noise();
    case_callee_return();
    case_callee_outparam();
    case_struct_ptr_cross_func(&ctx);
    init_global_from_env();
    g_m2_hole += read_global_unused();
    case_global_cross_func();
    case_recursive_callee(argc);
    case_icall_with_oracle(cb_taint_passthrough);
    (void)argv;
    return 0;
}
