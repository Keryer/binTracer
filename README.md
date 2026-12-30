# binTracer

**binTracer** 是一款基于 **IDA Pro (8.x / 9.x) Hex-Rays Microcode (`MMAT_LVARS`)** 的二进制数据流反向溯源引擎，专为 **AI Agent 静态漏洞审计** 与 **自动化逆向分析** 设计。

它直接依托 Hex-Rays 原生中间表示与类型/交叉引用信息，针对 IDA 反编译伪代码中的指定变量、危险函数实参、返回值、结构体成员或全局变量，高精度还原其上游数据流来源、沿途边界校验条件（Guards）与精确的伪代码证据链，并通过无头 `idat` CLI 以结构化 JSON / 紧凑 Markdown 形式交付给审计 Agent 使用。

---

## 核心能力

- **精准的函数内反向切片**：直接工作在 Hex-Rays `MMAT_LVARS` 阶段，处理嵌套微指令（`mop_d`）、寄存器/栈字节区间部分覆写、取址逃逸（`mop_a` / `&var`）、常量折叠与只读段（`.rodata`/`.rdata`）查表。
- **上下文敏感跨函数溯源**：基于调用栈（Call-String）精确匹配调用与返回，避免共享工具函数将无关调用点污染到当前审计路径；支持向上追溯 Caller 实参、向下钻取 Callee 返回值与出参写入（`out_param`）、跨函数结构体指针字段透传，以及全局变量跨函数写入点关联。
- **纯静态间接调用、虚表/`ops` 表与反向回调链消解**：将函数指针作为一等值建模，通过引擎自举 `call_target` 反向求值、二级虚表/`ops` 函数表还原（`FunctionTableIndex`，兼容 `.rodata` 与 PIE `.data.rel.ro`）、有界动态跳表枚举以及基于数据引用的反向回调函数 Caller 发现（`CallbackIndex`），无需 LLM 即可静态打通局部/分支函数指针、高阶传参回调、C++ 虚函数、结构体操作表及路由回调链。
- **路径约束与边界校验提取**：在反向回溯过程中收集支配当前路径的条件分支（如长度上限判断、空指针检查），连同对应的伪代码行一起附着在溯源边上，帮助审计 Agent 区分真实漏洞与已防护路径。
- **显式可信度与零静默失败**：每条边标注推导来源（`static_exact`、`static_may_alias`、`static_summary`、`static_rodata`、`agent_oracle`）与置信度；每个叶子节点强制给出明确终止原因（`taint_source`、`constant`、`param`、`global_entry`、`call_boundary`、`opaque_call`、`unresolved_indirect_call`、`cycle` 等）。
- **神经符号协同（Agent Oracle）**：当静态分析遇到虚表/函数指针等间接调用或未知专有函数时，可通过 `GuardedOracle` 按需回调外部 Agent/LLM 获取候选目标或函数摘要，并经过 IDB 真实性校验后继续静态展开。
- **前后端并发服务与危险点扫描**：前端 `BinTracerGateway`（HTTP JSON API + 线程安全 Python SDK）统一承载多 Agent 并发访问、多二进制路由（`binary_id`）、Worker 进程池、结果缓存、崩溃自愈与非阻塞 Oracle 调度；后端 `idat_worker` 严格单主线程常驻执行 IDA/Hex-Rays，并提供全库快速 `find_sinks` 危险调用点扫描。

---

## 系统架构与实现原理

```mermaid
flowchart TB
    Agents["多个并发 AI Agent / 审计脚本<br/>(HTTP JSON API / BinTracerClient SDK)"] --> GW["Frontend: BinTracerGateway<br/>(并发队列 + binary_id 路由 + LRU 缓存 + 进程守护)"]
    GW <--> Oracle["GuardedOracle (非阻塞异步调度)<br/>(Subprocess / OpenAI / Callback + 防幻觉校验)"]
    GW <--> Pool["BinaryWorkerPool (单 Worker 或只读副本多进程池)<br/>NDJSON over TCP (rpc.py)"]
    Pool --> Worker["Backend: idat_worker.py<br/>严格单主线程常驻 IDA 8.x / 9.x + Hex-Rays"]
    Worker --> Cache["DecompileCache & AliasIndex & SinkRegistry"]
    Cache --> Engine["Anchor -> IntraBackwardTracer -> InterProceduralTracer<br/>(mlist_t + MemPath 双轨 / CallStack / Guards / Summaries)"]
    Engine --> Graph["TraceGraph<br/>结构化 JSON / 紧凑 Markdown 视图"]
```

### 1. Hex-Rays `MMAT_LVARS` 与双轨状态建模

binTracer 不额外引入有损的自定义中间 IR，而是直接构建在 Hex-Rays `MMAT_LVARS` 阶段之上（此阶段已完成跨架构调用约定规范化与局部变量分配）：

- **标量/寄存器/栈/局部变量轨道（`MlistTarget`）**：直接封装 Hex-Rays 原生 `mlist_t` 与 `build_use_list` / `build_def_list` / `subtract`，天然具备字节区间级精度，能够准确处理宽窄寄存器重叠写（如 `rax` / `eax` / `al`）以及局部缓冲区部分覆盖。
- **指针/堆/结构体字段轨道（`MemPathTarget` & `GlobalTarget`）**：针对原生 `mlist_t` 将间接指针合并为粗粒度 `ALLMEM` 的局限，引擎在 `AliasIndex` 中维护轻量级基址+常量偏移归约，将类似 `v3 = a1 + 0x10; *(v3 + 8)` 的访问规范化为符号路径 `*(a1 + 0x18)[4]`（并结合 `ida_typeinf.udt_type_data_t` 还原结构体成员名），通过区间重叠判定（`EXACT` / `PARTIAL` / `MAY_ALIAS` / `NONE`）消除无关字段的误报别名。
- **取址逃逸感知**：扫描指令与嵌套 `mop_d` 中所有 `mop_a`（`&var`）操作数建立逃逸集合，确保后续经过 `m_stx` 间接写或出参函数（如 `recv`、`memcpy`、`strcpy`）写入栈变量的数据流能够被精确捕获。

### 2. 上下文敏感跨函数分析

`InterProceduralTracer` 以 `CallStack`（Call-String）维护当前调用链上下文：

- **精确调用-返回匹配**：当从某调用点 `caller:call_ea` 向下进入 `callee` 追踪返回值或出参并触及形参 `PARAM` 时，引擎仅弹出栈顶帧返回到该特定 `call_ea` 的对应实参，绝不混入该 `callee` 的其他无关调用者。
- **空栈扇出与增量展开**：当查询起点本身位于函数内部（`CallStack` 为空）且追溯到形参时，引擎通过 `compat.get_code_callers`（支持穿透 `FUNC_THUNK`）向 Caller 扇出；超出 `max_depth` 时将节点标记为 `max_depth` 并保留上下文栈，供后续按需调用 `expand_node()` 继续展开。
- **跨函数结构体字段与全局写点**：向下追踪 `out_param` 或向上返回指针参数时，通过 `deref_offset` / `deref_size` 保持指针解引用偏移一致；触及全局变量时，结合 `ida_xref` 数据引用定位写入函数并在函数内以 `writes_only` 模式过滤纯读函数。
- **递归保护**：当 `CallStack` 检测到同一函数再次入栈时，立即在图中生成 `cycle` 节点并终止该分支。

### 3. 路径 Guard 提取与结果可信度建模

- **Guard 条件收集**：跨基本块前驱回溯时，引擎检查前驱块末尾条件跳转指令（`m_j*`）及其前置比较指令（`m_set*`）是否与当前追踪目标相关，记录分支走向（`taken: true/false`）及对应伪代码行，附着在 `TraceEdge.guards` 上。
- **伪代码行精确回映**：`DecompileCache` 持有 `cfunc_t` 强引用保活 `mba_t`，并基于 `cfunc.get_eamap()` 与 `find_item_coords()` 建立 `EA <-> 伪代码行号` 双向索引，为每一跳提供人类及 LLM 可直接阅读的伪代码证据。

### 4. 函数摘要系统与 `GuardedOracle` 安全护栏

- **内置与动态摘要**：`SummaryRegistry` 预处理符号名修饰（`.`、`j_`、`__imp_`、`__isoc99_`、`@N`、`_chk` 等），内置常见 libc / POSIX / Win32 污点源（`recv`/`read`/`fread`/`fgets`/`getenv`/`ReadFile` 等）、内存字符串传播函数（`memcpy`/`strcpy`/`snprintf`/`sscanf`/`atoi` 等）及清零函数摘要，并支持外部 JSON 注入与 `compute_function_summary()` 自动推导。
- **四重安全护栏**：`GuardedOracle` 对所有外部 `OracleResolver` 调用强制执行：
  1. **会话级缓存去重**：相同障碍点直接复用缓存结果，不重复消耗调用预算；
  2. **硬预算限制**：达到 `max_calls` 上限后自动降级为静态终止叶子节点；
  3. **置信度过滤**：低于 `min_confidence` 的推断结果直接拒绝并记录告警；
  4. **IDB 真实性防幻觉校验**：间接调用候选目标必须通过 `ida_funcs.get_func` 存在于当前 IDB 中，摘要参数索引必须合法，否则予以剔除。

### 目录结构

```text
binTracer/
├── bintracer/
│   ├── compat.py               # IDA 8.x / 9.x API 兼容层（typeinf UDT、Xref、Thunk 解析、只读段读取）
│   ├── ida_ctx.py              # DecompileCache（cfunc 生命周期管理）、EA-伪代码行映射、桩函数解包
│   ├── anchor.py               # 查询锚点解析器（call_arg / var / return / out_param / global）
│   ├── core/
│   │   ├── state.py            # 双轨目标模型（MlistTarget / MemPathTarget / GlobalTarget）
│   │   ├── alias.py            # 函数内指针偏移归一化与 mop_a 取址逃逸分析
│   │   ├── icall.py            # 静态间接调用消解、FunctionTableIndex（虚表/ops表/跳表）与 CallbackIndex
│   │   ├── summaries.py        # 符号规范化与内置/自定义函数摘要注册表
│   │   ├── sinks.py            # 危险调用点（Sink）规则库与全库/单函数快速扫描
│   │   ├── intra_backward.py   # 函数内 CFG 反向切片引擎与路径 Guard 提取
│   │   ├── inter.py            # 上下文敏感跨函数调度引擎、expand_node 与动态摘要计算
│   │   └── oracle.py           # OracleResolver 接口（Subprocess / OpenAI / Callback / Null）与 GuardedOracle
│   ├── model/
│   │   └── graph.py            # TraceGraph / TraceNode / TraceEdge / GuardCondition 模型与序列化
│   ├── eval/
│   │   ├── dataset.py          # 多格式函数级 ELF 数据集加载器（JSON / JSONL / CSV / TSV）
│   │   ├── metrics.py          # TP/FP/TN/FN 评分、断链归因、Top Opaque Callees 与报告生成
│   │   └── runner.py           # 逐 ELF 生命周期隔离的批处理评测与失败 IR 诊断导出器
│   └── runtime/
│       ├── rpc.py              # 单线程安全 NDJSON TCP RPC 服务端与线程安全客户端
│       ├── idat_worker.py      # 单主线程常驻 IDA 后端服务（热缓存复用与静态执行）
│       ├── gateway.py          # 并发 HTTP JSON Gateway（多二进制路由、WorkerPool、缓存与异步 Oracle）
│       ├── client.py           # 面向并发审计 Agent 的线程安全 Python SDK（BinTracerClient）
│       └── idat_cli.py         # Headless idat / idat64 单次与批量命令行入口
└── tests/
    ├── unit/                   # 脱离 IDA 可直接运行的纯 Python 单元测试
    └── integration/            # x64 C 测试靶场与 Linux idat 端到端回归测试脚本
```

---

## 快速开始与使用指南

### 环境要求

- **Python**：3.8 及以上（无第三方强制运行时依赖，纯标准库实现）
- **IDA Pro**：8.x 或 9.x（需配备对应架构的 Hex-Rays Decompiler 插件）

### 前后端并发服务模式（HTTP Gateway + Python SDK）

当多个审计 Agent 需要并发访问 IDA 后端时，推荐启动常驻 `BinTracerGateway`：后端 `idat_worker` 仅冷启动加载一次二进制并保持严格的**单主线程**安全运行，前端 Gateway 负责多 Agent 并发排队、按 `binary_id` 路由（单 Worker 或多副本 Pool）、查询结果缓存、异常自愈以及**非阻塞异步 Oracle 调度**（等待外部 LLM 时绝不阻塞 IDA 主线程）。

#### 1. 启动 HTTP Gateway

```bash
# 托管单个二进制（默认 binary_id="default"），并启用外部 Agent Oracle
python3 -m bintracer.runtime.gateway \
  --host 127.0.0.1 --port 8080 \
  --binary target=/path/to/target.i64 \
  --workers 2 \
  --oracle-cmd "python3 /path/to/oracle.py"

# 同时托管多个不同二进制，分别路由
python3 -m bintracer.runtime.gateway \
  --binary httpd=/path/to/httpd.i64 \
  --binary libcgi=/path/to/libcgi.so.i64 \
  --idat /opt/ida-9.0/idat
```

#### 2. HTTP JSON API 端点

| 方法与路径 | 说明 |
| :--- | :--- |
| `GET /v1/health` | 健康检查，返回已注册 `binary_id` 列表与 Oracle 统计信息 |
| `GET /v1/workers` | 查看各 `BinaryWorkerPool` 状态、队列空闲数与重启次数 |
| `POST /v1/binaries` | 运行时动态注册/挂载新的二进制或外部 Worker 端点 |
| `DELETE /v1/binaries/<binary_id>` | 卸载并关闭对应二进制的 Worker Pool |
| `POST /v1/sinks` | 扫描危险函数调用点（如 `system`/`strcpy`/`memcpy`/`printf`），直接返回 `suggested_queries` |
| `POST /v1/pseudocode` | 获取带行号的函数反编译伪代码 |
| `POST /v1/ir` | 导出函数伪代码、局部变量表、逃逸集合与 `MMAT_LVARS` 微代码（用于诊断） |
| `POST /v1/trace` | 发起函数内或上下文敏感跨函数反向溯源（返回 `trace_id` 与完整图） |
| `POST /v1/expand` | 基于 `trace_id` 对 `max_depth` 节点做按需增量展开 |
| `POST /v1/summaries/register` | 向指定二进制池的全部 Worker 广播注册自定义函数摘要并刷新缓存 |
| `POST /v1/summaries/compute` | 自动推导并缓存内部函数的 `FunctionSummary` |

#### 3. 通过 `BinTracerClient` 并发调用

```python
from concurrent.futures import ThreadPoolExecutor
from bintracer.runtime.client import BinTracerClient

client = BinTracerClient("http://127.0.0.1:8080", default_binary_id="target")

# 1. 全库快速扫描危险调用点
sinks = client.find_sinks(categories=["command_injection", "buffer_overflow"])
queries = [q for item in sinks["findings"] for q in item["suggested_queries"]]

# 2. 多 Agent / 多线程并发溯源
with ThreadPoolExecutor(max_workers=8) as pool:
    traces = list(pool.map(client.trace, queries))
```

### Headless `idat` 单次命令行用法

在 Linux 服务器上直接通过 IDA 无头模式运行单条或批量溯源分析：

```bash
# IDA 9.x
idat -A -L/tmp/ida.log \
  -S"/path/to/binTracer/bintracer/runtime/idat_cli.py --query query.json --out out.json --markdown out.md" \
  target.i64

# IDA 8.x（默认启用跨函数模式并接入外部 Agent Oracle）
idat64 -A -L/tmp/ida.log \
  -S"/path/to/binTracer/bintracer/runtime/idat_cli.py --mode inter --max-depth 4 --oracle-cmd 'python3 /path/to/oracle.py' --query query.json --out out.json" \
  target.i64
```

**常用 CLI 参数：**

| 参数 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `--query` | 必填 | 输入查询 JSON 文件路径（支持单条对象或 `{"queries": [...]}` 批量格式） |
| `--out` | 必填 | 输出结果 JSON 文件路径 |
| `--markdown` | `None` | 可选，导出便于阅读与喂给 LLM 的紧凑树状 Markdown 报告 |
| `--mode` | `inter` | 分析模式：`intra`（仅函数内）或 `inter`（上下文敏感跨函数） |
| `--max-depth` | `3` | 跨函数/全局变量展开的最大跳数 |
| `--max-callers` | `8` | 调用栈为空时每个函数最多向上扇出的 Caller 数量 |
| `--max-nodes` / `--max-steps` | `200` / `1500` | 单次函数内分析的节点上限与 Worklist 步数上限 |
| `--summaries` | `None` | 可选，加载额外自定义函数摘要 JSON 文件 |
| `--oracle-cmd` | `None` | 可选，外部 Agent Oracle 可执行命令（通过 stdin/stdout JSON 通信） |
| `--oracle-budget` | `5` | 单次运行允许调用外部 Oracle 的最大次数（缓存命中不计入） |

### 查询格式（Query Schema）

支持 6 种查询锚点类型（`kind`）：

1. **`call_arg`**：追溯某次函数调用的第 `arg_idx` 个实参（漏洞审计最常用）
   ```json
   {
     "kind": "call_arg",
     "func": "handle_request",
     "callee": "memcpy",
     "occurrence": 0,
     "arg_idx": 1
   }
   ```
   - 也可用 `"call_ea": "0x401234"` 精确定位调用点；可选 `"deref_offset"` / `"deref_size"` 直接追踪指针实参指向的字段内容。
2. **`var`**：追溯函数内指定局部变量或指针结构体成员
   ```json
   {
     "kind": "var",
     "func": "parse_packet",
     "var_name": "v5",
     "line_no": 18,
     "field_offset": 8,
     "field_size": 4
   }
   ```
   - `line_no`（1-based 伪代码行号）、`insn_ea`、`field_offset` 均为可选。
3. **`return`**：追溯函数所有 `return` 语句的返回值来源（`{"kind": "return", "func": "sub_401000"}`）。
4. **`out_param`**：追溯函数通过指针形参写入给调用方的数据来源（`func`、`arg_idx`、可选 `field_offset` / `field_size`）。
5. **`global`**：追溯全局变量在当前函数内的写入来源（`func`、`global_ea` 或 `global_name`，可选 `size`、`insn_ea`、`writes_only`）。
6. **`call_target`**：直接追溯某次间接调用（`m_icall`）的目标函数指针表达式来源（`func`、可选 `call_ea` / `occurrence` / `peel_outer_load`）。

**批量查询与单条覆盖**：将多条查询放入 `{"queries": [ ... ]}` 即可共享同一次 IDA 反编译缓存；每条查询内部还可通过 `"mode"`、`"max_depth"`、`"expand_callers"`、`"expand_callees"`、`"expand_outparams"`、`"expand_globals"`、`"resolve_icalls_statically"`、`"expand_callback_callers"`、`"max_icall_targets"`、`"use_oracle"` 覆盖全局设置。

### 输出结果结构

输出 JSON 包含完整的溯源有向无环图（`nodes`、`edges`、`root_id`、`leaves`、`warnings`、`stats`）：

```json
{
  "ok": true,
  "mode": "single",
  "analysis_mode": "inter",
  "ida_version": "9.0",
  "trace": {
    "root_id": "n1",
    "leaves": ["n4"],
    "nodes": [
      {
        "node_id": "n1",
        "kind": "anchor",
        "func_name": "case_callee_outparam",
        "insn_ea": "0x401280",
        "pseudocode_line": 10,
        "pseudocode": "sink_consume_m2(res);",
        "location": "sink_consume_m2.arg[0] (res)",
        "provenance": "static_exact",
        "termination_reason": null
      },
      {
        "node_id": "n4",
        "kind": "taint_source",
        "func_name": "case_callee_outparam",
        "insn_ea": "0x40125a",
        "pseudocode_line": 6,
        "pseudocode": "v1 = getenv(\"M2_OUT\");",
        "location": "getenv()",
        "provenance": "static_summary",
        "termination_reason": "taint_source"
      }
    ],
    "edges": [
      {
        "src_id": "n4",
        "dst_id": "n1",
        "relation": "call_ret",
        "provenance": "static_summary",
        "confidence": 1.0,
        "guards": []
      }
    ]
  }
}
```

### 外部 Agent Oracle 接入协议

当使用 `--oracle-cmd`（`SubprocessOracle`）接入外部审计 Agent 时，引擎会向子进程 `stdin` 写入 JSON：

```json
{
  "obstacle": {
    "kind": "indirect_call",
    "func_ea": "0x401400",
    "func_name": "case_icall_with_oracle",
    "insn_ea": "0x401432",
    "pseudocode_snippet": "   5:   res = cb(arg);",
    "micro_op": "icall rbx",
    "target_expr": "cb()",
    "callee_name": "",
    "callee_ea": null,
    "callee_pseudocode": ""
  }
}
```

子进程需在 `stdout` 返回单行 JSON（针对 `indirect_call` 返回候选目标；针对 `opaque_call` 返回 `summary`）：

```json
{
  "targets": ["cb_taint_passthrough"],
  "confidence": 0.95,
  "reasoning": "调用点由 main 传入 cb_taint_passthrough"
}
```

如果在 Python 进程内直接嵌入 `binTracer`，也可使用 `OpenAICompatOracle` 直接对接 OpenAI 兼容模型接口，或使用 `CallbackOracle` 绑定自定义 Python 回调。

---

## 数据集批量评测与失败诊断

针对带有函数级标签的 ELF 数据集，可使用 `bintracer.eval.runner` 自动完成逐 ELF 加载、危险点扫描、批量反向溯源、Precision/Recall/F1 统计、断链归因（`no_sink_found`、`broken_by_opaque_call`、`broken_by_unresolved_icall`、`broken_by_no_writer`、`guarded_path` 等），并自动将失败样本（`FN` / `FP` / `ERROR`）的伪代码、TraceGraph 以及 `MMAT_LVARS` 微代码导出为诊断包。

### 清单格式（JSON / JSONL / CSV / TSV）

支持常见字段别名，并会自动识别 `func` 中的 `0x...` 十六进制地址（兼容 stripped ELF）：

```json
[
  {"elf": "httpd", "func": "handle_cgi", "label": 1, "cwe": "CWE-78", "category": "command_injection"},
  {"elf": "httpd", "func": "0x4021a0", "label": 0, "cwe": "CWE-120"}
]
```

### 运行评测

```bash
python3 -m bintracer.eval.runner \
  --manifest /path/to/labels.jsonl \
  --dataset-root /path/to/elves \
  --out-dir /tmp/bintracer_eval \
  --idat /opt/ida-9.0/idat \
  --workers 2 \
  --max-depth 4 \
  --dump-diagnostics failures \
  --resume
```

输出目录包含：
- `results.jsonl`：逐样本流式落盘结果（支持 `--resume` 断点续跑）；
- `report.json` / `report.md`：混淆矩阵、Precision/Recall/F1、FN/FP/ERROR 归因表、Top Opaque Callees 与分组指标；
- `diagnostics/*.diag.json`：失败样本的目标函数与边界函数完整伪代码、`lvars` 及 `MMAT_LVARS` 微代码片段。

---

## 测试验证

### 1. 本地单元测试（无需安装 IDA）

核心数据结构、状态区间重叠逻辑、符号规范化、函数摘要、`CallStack` 上下文调度与 `GuardedOracle` 护栏均支持纯 Python 运行：

```bash
pytest tests/unit -v
```

### 2. Linux 服务器 `idat` 端到端集成测试

在安装有 IDA Pro 8.x / 9.x 及 `gcc` 的 Linux 环境下，可直接编译内置 C 语言 x64 靶场并调用真实 `idat` / `idat64` 验证函数内与跨函数精度：

```bash
# 函数内反向切片回归测试（覆盖算术链、分支合并、Guard、结构体字段、recv->memcpy、取址写入、循环、只读表、间接调用）
python3 tests/integration/run_idat_tests.py --opt -O1

# 跨函数与 Agent Oracle 回归测试（覆盖向上溯源、上下文敏感防泄漏、出参、跨函数结构体、全局写点、递归环、Oracle 间接调用）
python3 tests/integration/run_idat_m2_tests.py --opt -O1

# 纯静态间接调用、虚表/ops 函数表、动态跳表与反向回调链回归测试
python3 tests/integration/run_idat_m3_tests.py --opt -O1

# 前后端并发 Gateway + idat_worker + BinTracerClient 端到端集成测试
python3 tests/integration/run_gateway_e2e.py --opt -O1

# 如 idat 不在 PATH 中，可显式指定路径
python3 tests/integration/run_gateway_e2e.py --idat /opt/ida-9.0/idat --opt -O1
```
