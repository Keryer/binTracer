#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef int (*m3_fn_t)(int);
typedef int (*sys_fn_t)(const char *);

static volatile int g_m3_sink = 0;

__attribute__((noinline))
void sink_consume_m3(int val) {
    g_m3_sink += val;
}

/* Helpers */
__attribute__((noinline))
static int fp_const_clean(int x) {
    (void)x;
    return 7;
}

__attribute__((noinline))
static int fp_taint_env(int x) {
    const char *s = getenv("M3_BRANCH_FP");
    return (s ? atoi(s) : 0) + x;
}

__attribute__((noinline))
static int fp_passthrough(int x) {
    return x + 3;
}

__attribute__((noinline))
static int fp_unrelated_noise(int x) {
    const char *s = getenv("M3_NOISE_LEAK");
    return (s ? atoi(s) : 0) + x;
}

/* 1. Intra-function branch-merged function pointer */
__attribute__((noinline))
void case_local_branch_fp(int cond, int base) {
    m3_fn_t fn = (cond > 0) ? fp_const_clean : fp_taint_env;
    int res = fn(base);
    sink_consume_m3(res);
}

/* 2. Context-sensitive higher-order callback parameter (must NOT leak noise caller) */
__attribute__((noinline))
int invoke_higher_order(m3_fn_t cb, int v) {
    return cb(v);
}

__attribute__((noinline))
void noise_higher_order_caller(void) {
    int r = invoke_higher_order(fp_unrelated_noise, 0);
    g_m3_sink += r;
}

__attribute__((noinline))
void case_higher_order_param_fp(void) {
    const char *s = getenv("M3_PARAM_FP");
    int tainted = s ? atoi(s) : 0;
    int res = invoke_higher_order(fp_passthrough, tainted);
    sink_consume_m3(res);
}

/* 3. Two-level C `ops` struct table (`dev.ops->read`) */
typedef struct {
    m3_fn_t open_fn;
    m3_fn_t read_fn;
} DevOps;

typedef struct {
    int id;
    const DevOps *ops;
} DevCtx;

__attribute__((noinline))
static int uart_open(int flags) {
    return flags;
}

__attribute__((noinline))
static int uart_read(int chan) {
    const char *s = getenv("M3_UART_OPS");
    return (s ? atoi(s) : 0) + chan;
}

static const DevOps g_uart_ops = {
    uart_open,
    uart_read,
};

__attribute__((noinline))
void init_uart_ctx(DevCtx *ctx) {
    ctx->id = 1;
    ctx->ops = &g_uart_ops;
}

__attribute__((noinline))
void case_struct_ops_table(int chan) {
    DevCtx ctx;
    init_uart_ctx(&ctx);
    int val = ctx.ops->read_fn(chan);
    sink_consume_m3(val);
}

/* 4. Simulated Itanium C++ vtable `[offset_to_top=0, rtti=0, vfunc0, vfunc1]` */
typedef struct SimulatedObj SimulatedObj;
typedef int (*vmethod_t)(SimulatedObj *, int);

struct SimulatedObj {
    const vmethod_t *vptr;
    int factor;
};

__attribute__((noinline))
static int derived_vfunc0(SimulatedObj *self, int x) {
    return self->factor + x;
}

__attribute__((noinline))
static int derived_vfunc1(SimulatedObj *self, int x) {
    const char *s = getenv("M3_VTABLE");
    return (s ? atoi(s) : 0) + self->factor + x;
}

static const vmethod_t g_derived_vtable[4] = {
    (vmethod_t)0,
    (vmethod_t)0,
    derived_vfunc0,
    derived_vfunc1,
};

__attribute__((noinline))
void derived_ctor(SimulatedObj *self) {
    self->vptr = &g_derived_vtable[2];
    self->factor = 5;
}

__attribute__((noinline))
void case_simulated_vtable(int x) {
    SimulatedObj obj;
    derived_ctor(&obj);
    int res = obj.vptr[1](&obj, x);
    sink_consume_m3(res);
}

/* 5. Bounded dynamic dispatch array */
__attribute__((noinline))
static int cmd_ping(int a) {
    return a + 1;
}

__attribute__((noinline))
static int cmd_taint_payload(int a) {
    const char *s = getenv("M3_DISPATCH");
    return (s ? atoi(s) : 0) + a;
}

static const m3_fn_t g_cmd_handlers[2] = {
    cmd_ping,
    cmd_taint_payload,
};

__attribute__((noinline))
void case_dispatch_array(unsigned int cmd_id, int arg) {
    int res = g_cmd_handlers[cmd_id & 1u](arg);
    sink_consume_m3(res);
}

/* 6. Reverse callback caller discovery: sink is INSIDE registered callback */
typedef struct {
    int route_id;
    void (*handler)(int);
} RouteEntry;

__attribute__((noinline))
void registered_route_cb(int payload) {
    sink_consume_m3(payload);
}

__attribute__((noinline))
void noop_route_cb(int payload) {
    g_m3_sink ^= payload;
}

static const RouteEntry g_routes[2] = {
    {10, registered_route_cb},
    {20, noop_route_cb},
};

__attribute__((noinline))
void dispatch_route_request(unsigned int idx) {
    const char *s = getenv("M3_ROUTE_CB");
    int req_val = s ? atoi(s) : 0;
    g_routes[idx & 1u].handler(req_val);
}

/* 7. Indirect dangerous sink call via local function pointer */
__attribute__((noinline))
void case_indirect_sink(const char *cmd) {
    sys_fn_t runner = system;
    if (cmd != NULL) {
        runner(cmd);
    }
}

int main(int argc, char **argv) {
    case_local_branch_fp(argc, 1);
    noise_higher_order_caller();
    case_higher_order_param_fp();
    case_struct_ops_table(0);
    case_simulated_vtable(2);
    case_dispatch_array((unsigned int)argc, 0);
    dispatch_route_request((unsigned int)argc);
    if (argc > 1000) {
        case_indirect_sink(argv[0]);
    }
    return 0;
}
