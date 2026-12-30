#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

typedef struct {
    int magic;
    int padding;
    int len;
    int flags;
} PacketCtx;

typedef int (*handler_fn)(int);

static volatile int g_sink_hole = 0;
static const void *volatile g_ptr_hole = NULL;

__attribute__((noinline))
void sink_consume(int val) {
    g_sink_hole += val;
}

__attribute__((noinline))
void sink_consume_ptr(const void *ptr) {
    g_ptr_hole = ptr;
    if (ptr != NULL) {
        g_sink_hole += ((const unsigned char *)ptr)[0];
    }
}

__attribute__((noinline))
static int helper_double(int x) {
    return x * 2;
}

static const int g_rodata_table[4] = {10, 20, 42, 99};
static const handler_fn g_const_handlers[2] = {helper_double, NULL};

/* 1. Direct assignment + arithmetic from parameter */
__attribute__((noinline))
void case_arith_chain(int a1, int a2) {
    int v1 = a1 + 10;
    int v2 = (v1 * 3) ^ a2;
    sink_consume(v2);
}

/* 2. If/else branch PHI merge from two parameters */
__attribute__((noinline))
void case_branch_merge(int cond, int a1, int a2) {
    int chosen;
    if (cond > 0) {
        chosen = a1 + 1;
    } else {
        chosen = a2 + 2;
    }
    sink_consume(chosen);
}

/* 3. Guarded length check before sink */
__attribute__((noinline))
void case_guard_check(int len) {
    if (len > 0x100) {
        return;
    }
    if (len <= 0) {
        return;
    }
    sink_consume(len);
}

/* 4. Struct field offset normalization (ctx->len vs unrelated ctx->flags) */
__attribute__((noinline))
void case_struct_fields(PacketCtx *ctx, int new_len, int new_flags) {
    ctx->len = new_len;
    ctx->flags = new_flags;
    sink_consume(ctx->len);
}

/* 5. recv -> stack buffer -> memcpy -> sink_consume_ptr */
__attribute__((noinline))
void case_stack_memcpy_recv(int fd) {
    char raw_buf[64];
    char dst_buf[64];
    ssize_t n = recv(fd, raw_buf, sizeof(raw_buf), 0);
    if (n > 0) {
        memcpy(dst_buf, raw_buf, (size_t)n);
        sink_consume_ptr(dst_buf);
    }
}

/* 6. Address-taken pointer write: p = &x; *p = a1; sink(x); */
__attribute__((noinline))
void case_addr_taken_ptr(int a1) {
    int x = 0;
    int *p = &x;
    *p = a1 + 7;
    sink_consume(x);
}

/* 7. Loop cycle termination */
__attribute__((noinline))
void case_loop_cycle(int start, int count) {
    int acc = start;
    for (int i = 0; i < count; i++) {
        acc += i;
    }
    sink_consume(acc);
}

/* 8. Constant zero idiom */
__attribute__((noinline))
void case_zero_const(int unused) {
    (void)unused;
    int z = 0;
    sink_consume(z);
}

/* 9. Read-only static table lookup */
__attribute__((noinline))
void case_rodata_table(void) {
    int val = g_rodata_table[2];
    sink_consume(val);
}

/* 10. Dynamic indirect call & static rodata indirect call */
__attribute__((noinline))
void case_indirect_call(handler_fn cb, int arg) {
    int res = cb(arg);
    sink_consume(res);
}

__attribute__((noinline))
void case_static_rodata_icall(int arg) {
    int res = g_const_handlers[0](arg);
    sink_consume(res);
}

int main(int argc, char **argv) {
    PacketCtx ctx = {1, 0, 2, 3};
    case_arith_chain(argc, argc + 1);
    case_branch_merge(argc, 10, 20);
    case_guard_check(argc);
    case_struct_fields(&ctx, argc, 99);
    if (argc < 0) {
        case_stack_memcpy_recv(0);
    }
    case_addr_taken_ptr(argc);
    case_loop_cycle(argc, 4);
    case_zero_const(argc);
    case_rodata_table();
    case_indirect_call(helper_double, argc);
    case_static_rodata_icall(argc);
    (void)argv;
    return 0;
}
