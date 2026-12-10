# ip_proxy_version2 代理池工具设计文档

> 版本：v1.0（已确认，2026-12-09）
> 日期：2026-12-09
> 用途：为 Burp / Proxifier 等本地工具提供统一出口 IP 代理池，含代理转发与代理池维护两大模块。

---

## 1. 目标与边界

### 1.1 要解决的问题

- Burp、Proxifier、curl、扫描器等工具各自配置代理麻烦，且免费/测绘渠道拿到的代理节点存活率低、状态未知。
- 需要一个本地常驻服务：**对内**维护一个"已知可用"的代理节点池（Quake 获取 + 轮询验证），**对外**暴露稳定的 HTTP / SOCKS5 代理入口，客户端只配一个固定地址，出口 IP 由池子调度。

### 1.2 核心能力

| 能力 | 说明 |
|---|---|
| 对外 HTTP 代理 | 标准 HTTP 正向代理，支持绝对 URI 转发 + CONNECT 隧道（HTTPS） |
| 对外 SOCKS5 代理 | RFC1928，CONNECT 命令，无认证 / 用户名密码认证（v1 不做 UDP ASSOCIATE） |
| 上游节点混合 | 池内节点可以是 http / https / socks5 类型，入口协议与上游协议任意组合桥接 |
| 节点获取 | Quake API 定时/手动拉取；手动导入（文本/文件）；预留通用源扩展接口 |
| 节点验证 | 并发轮询验证，三态管理：未验证 / 可用 / 不可用；不可用节点低频复活探测 |
| 调度策略 | 轮询 / 随机 / 低延迟优先 / 会话粘性（sticky），失败自动切换下一节点 |
| 管理接口 | REST API + 内嵌轻量 Web 页面：节点列表、状态筛选、手动增删、触发拉取/验证、统计 |

### 1.3 非目标（v1 不做）

- 不做代理链多级级联（client → 本工具 → 单个上游节点 → 目标，只有一跳上游）。
- 不做 SOCKS5 UDP、不做上游代理认证之外的复杂鉴权体系。
- 不做分布式多机部署（单机单进程即可，模块可在配置中独立开关）。
- 不做流量内容改写/抓包（那是 Burp 的事，本工具只做透明转发）。

---

## 2. 总体架构

```
 Burp / Proxifier / curl / 扫描器
        │
        │  固定入口（只配一次）
        ▼
┌─────────────────────────────────────────────────────┐
│                  ipproxy 单进程                      │
│                                                     │
│  ┌────────────── 代理模块 ──────────────┐            │
│  │  HTTP Listener :28888               │            │
│  │  SOCKS5 Listener :28080             │            │
│  │        │                            │            │
│  │   [入口鉴权] → [调度器 Selector]     │            │
│  │        │            │               │            │
│  │   上游拨号器(http/socks5 dialer)     │            │
│  │        │                            │            │
│  └────────┼────────────────────────────┘            │
│           │  读取可用节点 / 回写运行时失败            │
│           ▼                                         │
│  ┌────────────── 池存储 (SQLite) ──────────────┐     │
│  │  nodes: ip/port/type/state/latency/stats   │     │
│  └────────▲───────────────────────────────────┘     │
│           │                                         │
│  ┌────────┴───────── 维护模块 ─────────────┐         │
│  │  Fetcher: Quake源 / 手动导入 / 通用源    │         │
│  │  Validator: 并发验证 worker 池          │         │
│  │  Scheduler: 轮询调度(按状态分频)         │         │
│  └─────────────────────────────────────────┘         │
│                                                     │
│  Admin: REST API + Web UI :9090（仅本机）            │
└─────────────────────────────────────────────────────┘
        │
        ▼  经上游节点出网
     目标站点
```

- **单进程、双模块**：代理模块与维护模块通过池存储解耦，代理模块只读"可用"节点，维护模块负责状态流转；代理运行时的连接失败会反馈给维护模块（触发复核），形成闭环。
- 配置中 `proxy.enabled` / `maintainer.enabled` 可独立开关，需要时可拆成两个进程跑（共享同一个 SQLite 文件，WAL 模式）。

### 2.1 技术栈（推荐：Go）

| 项 | 选择 | 理由 |
|---|---|---|
| 语言 | **Go 1.22+** | 单二进制交付、TCP 转发并发性能好、标准库 net/http 自带 CONNECT 处理基础，SOCKS5 有成熟轻量库 |
| 存储 | SQLite（modernc.org/sqlite，纯 Go 无 cgo） | 单文件零部署，Web UI 查询/筛选方便，WAL 支持双进程读写 |
| 配置 | 零配置启动；可选 yaml 仅 storage/log；运行配置存 SQLite（页面维护，默认值兜底）；Quake token 页面管理（env 兜底） | 配置分层见第6节 |
| Web UI | Go embed 内嵌单页（原生 JS 或 htmx，不引前端构建链） | 管理页面够用即可，避免 node_modules |
| 交付 | `ipproxy` 单二进制（零配置启动，不附带配置文件） | macOS 本机直接跑；如需容器化，镜像按 bountyteam 流程先确认再推送 |

> 备选：Python(asyncio) 实现更快出原型，但转发性能、部署便利性都明显差于 Go；若你更希望后续自己用 Python 二次开发，可改选 Python，架构不变。

---

## 3. 代理模块设计

### 3.1 入口监听

| 监听 | 默认地址 | 协议 | 鉴权 |
|---|---|---|---|
| HTTP 代理 | `127.0.0.1:28888` | HTTP/1.1 正向代理（绝对 URI + CONNECT） | 可选 Proxy-Authorization: Basic |
| SOCKS5 代理 | `127.0.0.1:28080` | RFC1928 CONNECT，域名/IPv4/IPv6 地址类型 | 可选用户名密码（RFC1929） |

- **默认只绑定 127.0.0.1**，防止变成公网开放代理；如需给局域网其他机器/虚拟机用，显式改 bind 并强制开启鉴权。
- HTTP 入口同时支持 `CONNECT host:443` 隧道与普通 `GET http://...` 转发；HTTPS 上游节点走 TLS 拨号。
- 空闲/半开连接超时、单连接最大存活时间可配，避免 Burp 长连接把死节点挂住。

### 3.2 上游拨号（协议桥接）

入口协议 × 上游类型全组合支持：

| 入口 \ 上游 | http/https 节点 | socks5 节点 |
|---|---|---|
| HTTP CONNECT | 向上游发 CONNECT，等 200 后双向 pipe | SOCKS5 握手后双向 pipe |
| HTTP 普通请求 | 直接转发绝对 URI 请求（标准正向代理级联） | SOCKS5 建连后原样转发 HTTP 字节流 |
| SOCKS5 CONNECT | 向上游发 CONNECT 建隧道 | SOCKS5 级联握手 |

- 上游节点若带认证（user:pass），握手时携带。
- 拨号超时默认 8s（可配），隧道建立后切换为长超时 + 双向 io.Copy。

### 3.3 调度器（Selector）

只从 `state=available` 的节点中选（池空时行为见 3.5）。策略可配：

| 策略 | 行为 | 适用 |
|---|---|---|
| `round_robin`（默认） | 可用节点轮询 | 扫描类流量，均匀分摊出口 IP |
| `random` | 随机 | 简单打散 |
| `latency` | 按最近验证延迟加权，越低越优先 | 交互浏览、Burp 手工测试 |
| `sticky` | 按**客户端 IP** 自动粘性，TTL 内固定节点（2026-12-10 修正：原退化为轮询、TTL 不生效） | 不想改用户名又要出口 IP 稳定的场景 |

**轮换与粘性互斥（2026-12-10 澄清）**：轮换模式（round_robin/random/latency）由 `rotate_every` 调粒度（每 N 次选路换节点，仅轮询下标路径）；粘性模式（sticky 策略按客户端、`session-xxx` 按显式 key）由 `sticky_ttl` 调保持时长，TTL 内 rotate_every 不参与，仅在会话新建/过期分配节点时走轮询下标。两者管不同阶段，不冲突。

**候选池过滤器（2026-12-10 新增，用户要求）**：`proxy.selection{country, city, anonymity, max_latency_ms}` 页面可配、热生效——选路只从匹配过滤条件的可用节点中选（如 国家=中国 · 城市=杭州 · 匿名度=高匿 · 延迟≤200ms）；空字段/0=不限；延迟筛选排除无延迟数据的节点；无匹配节点时返回 503；`node-ID` 钉死绕过过滤（显式指定优先）。过滤在调度器候选池阶段生效，对所有入口协议/策略一致。

**sticky key 与显式选路（重点设计）**：入口鉴权的用户名承载路由指令，密码为共享密钥。这样 Burp / Proxifier 不改任何插件，只改上游代理账号就能控制出口：

| 用户名格式 | 语义 |
|---|---|
| `pool`（普通账号） | 走默认策略 |
| `session-<任意串>` | 以该串为 sticky key，同 key 在 TTL（默认 10min，可配）内固定同一出口节点 |
| `node-<节点ID>` | 钉死指定节点（调试/复现用），节点不可用时按配置报错或回落 |

- HTTP 入口每请求可选路；CONNECT/SOCKS 隧道按连接选路（隧道建立后出口 IP 天然固定）。
- 可选 `rotate_every`：普通账号下每 N 个请求或每 T 秒强制换节点（IP 轮换扫描场景）。

### 3.4 失败处理与运行时反馈

- **区分两类失败**：
  - 上游拨号/握手失败、隧道建立后短时间内异常断开 → 记节点一次 runtime failure；
  - 目标返回 4xx/5xx、目标主动 RST → **不算节点失败**（目标拒绝不等于代理坏了）。
- 单请求失败自动换下一节点重试，默认最多 2 次（仅对"尚未向目标发出请求字节"的阶段重试，避免 POST 重放副作用；CONNECT 未收到 200 前可安全重试）。
- 节点 runtime failure 累计达阈值（默认 3 次/5min）→ 状态降为 `suspect` 内部计数并通知维护模块**立即插队复核**；复核失败才正式打 `unavailable`。避免单次网络抖动误杀节点。

### 3.5 池空行为（2026-12-10 修订：本机直连兜底）

- **池空（无任何可用节点）→ 本机直连转发**：调度器返回虚拟 `direct` 节点，三个入口均直连目标；代理日志节点列显示"本机直连"，统计含 `direct` 计数。未验证节点兜底功能已移除（`allow_unverified_fallback` 配置项删除）。
- **安全边界**：选路过滤无匹配但池内仍有可用节点时**仍返回 503**，不直连——防止国家/城市限制被直连悄悄绕过泄漏真实 IP。
- `node-ID` 钉死不可用节点仍报错（显式指定优先于兜底）。

---

## 4. 代理池维护模块设计

### 4.1 节点模型与状态机

```
nodes 表核心字段：
  id, ip, port, type(http|https|socks5), username, password,
  state(unverified|available|unavailable),
  source(quake|manual|...), exit_ip, latency_ms, anonymity,
  country, province, city,   -- 地区标签（国家；中国补省市）
  fail_count, success_count, last_check_at, last_available_at, next_check_at,
  created_at, updated_at, tags
```

状态机（三态对外，suspect 只是内部计数不单独成态）：

```
  新节点入库 ──► unverified
                    │ 验证通过
                    ▼
                available ◄──────┐
                    │            │ 复活探测通过
                    │ 验证失败    │
                    ▼            │
                unavailable ─────┘
                    │ 保留期 unavailable_retention(默认5小时) 到期
                    ▼
                  物理删除
```

- 去重键：`ip + port + type`；重复导入只更新 source/时间戳，不重置已有状态。
- **不可用节点保留 5 小时（2026-12-09 用户修订，原 5 天）**：期间既是复活探测对象，也是**去重黑名单**——Quake 拉取/手动导入撞到保留期内的 unavailable 节点时直接跳过，不重置状态、不浪费验证资源；到期后物理删除，此后若再被拉取到则按新节点重新走验证。
- `exit_ip`：验证时通过代理访问回显服务拿到的真实出口 IP（ NAT 代理池常见 ip≠exit_ip），对渗透时确认"我现在是哪个 IP 出去"很有用，Web UI 直接展示。

### 4.2 节点获取（Fetcher）

**源接口抽象**（便于后续加 Fofa/Hunter/免费代理订阅）：

```go
type Source interface {
    Name() string
    Fetch(ctx context.Context, budget Budget) ([]RawNode, error)
}
```

**Quake 源（v1 内置）**：

- 接口：`POST https://quake.360.net/api/v3/search/quake_service`（实测修正：路径为 `/api/v3/search/{索引名}`，裸 `/api/v3/search` 返回 404；参考 Deadpool 项目），Header `X-QuakeToken`，body `{query, start, size, latest, include:["ip","port","service.name"]}`；成功响应 `code: 0`（数字），错误为字符串 qcode（如 q3005 限流）。
- 配置项：token（**页面配置落库**，2026-12-10 用户要求；库中为空时启动回退 env `QUAKE_TOKEN`，env 解析值不自动落库）、query（测绘语句，**由你提供已验证有效的 dork**，文档给示例占位）、size/页数上限、拉取周期（默认手动 + 每 24h 一次）。
- 结果映射：`ip/port/transport` 直取；`service.name` → 节点 type 的映射规则可配置（如 socks5 类指纹 → socks5，http 代理类指纹 → http），映射不上的丢弃并计数。
- **积分预算保护（重点）**：Quake 查询消耗积分。
  - `max_queries_per_day`（默认 10）硬上限，超限自动停拉并在 Admin 告警；
  - 拉取结果先本地去重再入库，`latest: true` 只取增量；
  - 每次拉取记录消耗与新增节点数，统计页可见"积分 → 可用节点"转化率。
- 预期管理：测绘识别的"疑似代理"实际可中继比例通常很低（个位数百分比），验证模块是池子质量的核心，拉取只是补充弹药。

**手动导入（v1 内置）**：

- Admin API / Web UI 粘贴或上传文件，格式每行 `ip:port[:type][:user:pass]`（type 缺省 http），或 `scheme://user:pass@ip:port` URL 格式，自动识别。
- 入库即 `unverified`，自动触发一轮验证。

### 4.3 验证器（Validator）

- **验证方式**：通过被测代理向 check URL 发起真实请求（不是只 ping 端口）：
  - 默认 check URL：`https://myip.ipip.net/json`（主）+ `http://httpbin.org/ip`（备），回显出口 IP 顺便落 exit_ip 字段（实测 api.ipify.org 国内不可达，弃用）；
  - 可配多目标 + 期望条件（状态码 / 响应体包含某字符串），任一通过即算通过；
  - 支持自定义 UA（默认给浏览器样式 UA，可配成你统一的 Chrome UA 指纹）。
- **并发模型**：worker 池，默认并发 50、单节点超时 10s、失败重试 1 次（重试仍败才计失败）。
- **测量落库**：latency_ms、exit_ip、成功/失败计数、last_check_at。
- **地区标签（2026-12-10 新增，用户要求）**：按国家打标，中国补省份城市（UI 显示如 `中国·浙江·杭州`，直辖市/港澳去重相邻重复）。双数据源：
  - **权威源**：验证回显 ipip 自带 `data.location[国家,省,市,...]`，验证通过时零额外请求给**出口 IP** 打标并覆盖初始标签（NAT 代理节点 ip≠exit_ip 场景准确）；httpbin 兜底验证无归属地时保留已有标签；
  - **初始源**：Quake 响应 `location.country_cn/province_cn/city_cn`（include 须用点路径，裸 `location` 被 q2001 拒绝，实测确认），入库即给节点 IP 打初始标签；重复导入只补空不覆盖；
  - UI 节点表"地区"列 + 国家筛选下拉；API `GET /api/nodes?country=中国`。
- **匿名度三级标签（2026-12-10 新增，用户要求）**：验证通过后探测并打标 `elite(高匿) / anonymous(普匿) / transparent(透明) / unknown`：
  - **必须明文 HTTP 探测**（HTTPS 隧道内代理无法注入头）：http/https 节点用绝对 URI 正向代理转发，socks5 节点隧道后明文请求 `anonymity_url`（默认 `http://httpbingo.org/headers`，设 `off` 禁用）。**回显服务选型坑（2026-12-10 实测）**：httpbin.org 剥离 Via/XFF 永远测不出；https 回显走 CONNECT 无法注入；httpbingo.org 明文 http 忠实回显但 fly.io 边缘给每请求追加 Via/XFF；
  - **分类 v3（跳数差分）**：直连基线（10min 缓存）对照——XFF 跳数 > 基线跳数 = 注入客户端侧跳 → **透明**（边缘只追加代理出口跳、跳数恒定；本机多出口 NAT 使首跳比对不可靠，故用跳数）；泄漏类头值含真实 IP → **透明**；Via 值相对基线变化（边缘 Via 恒定）/新增代理痕迹头/新增泄漏类头 → **普匿**；其余 **高匿**；探测失败 → unknown（不定罪）；
  - `reject_transparent: true`（默认）：透明代理判不可用（防真实 IP 泄漏）；普匿/高匿仅打标签不影响可用性；UI 节点表新增"匿名性"列。
- **验证目标合法性**：check URL 仅允许配置为无害回显服务或你自己控制的目标，不做任何扫描行为。

### 4.4 任务系统（2026-12-10 新增，用户要求）

所有拉取/验证动作统一为**任务**，单 worker 串行执行、全部排队、执行数据落库（SQLite `tasks` 表，保留最近 500 条）：

- **任务类型**：`fetch_quake`（Quake拉取）/ `validate_round`（轮询验证，**按状态拆分**：detail=unverified 未验证首检——只验到期新节点；available 可用节点复核 / unavailable 不可用复活探测——**均全量检查该状态所有节点**（2026-12-10 用户要求，不按单节点到期时间过滤），任一节点计时到期即触发全量任务，任务内按 max_checks_per_round 分批执行不截断，扫完计时重置对齐，之后每 recheck 间隔一次全量；复活探测顺带清理超保留期节点；各类独立任务独立记录，无到期节点的类别不产生空任务）/ `validate_state`（手动指定状态验证，空=全量）/ `check_node`（单节点复核）
- **触发来源**：auto（定时）/ manual（页面手动）/ feedback（运行时失败反馈）/ import（导入后）/ fetch（拉取后追加验证）
- **任务命名（2026-12-10 用户要求）**：页面任务名 = 触发来源徽章 + 类别名，如"定时·可用节点复核"、"手动·节点复核 #12"、"导入·未验证首检"，手动/自动一目了然；复活探测任务顺带清理超保留期节点（result 含 purged）
- **状态机**：`queued → running → success | failed`；记录 created/started/finished 时间、result（JSON 执行数据：检查数/通过/失败/新增/黑名单跳过等）、error
- **排队与去重**：FIFO 通道队列（容量256，满则任务记失败）；定时轮次与反馈复核按"同类型同明细已有排队/执行中"去重防堆积；手动任务总是入队
- **串行保证**：Executor 单 goroutine 消费，任务体同步执行；调度器只负责产生任务，不再自行并发
- **重启恢复**：构造期把遗留 queued/running 任务标记 failed（"interrupted by restart"），先于任何新提交，避免误杀
- **页面**：任务执行面板（排队数/执行中高亮/最近20条历史：类型、触发、状态、执行数据、排队/开始时间、耗时），5s 自动刷新；`GET /api/tasks`
- 手动操作 API（fetch/validate/check/导入）返回 `task_id`，可在任务面板跟踪

### 4.5 代理日志（2026-12-10 新增，用户要求）

每请求/隧道级转发记录落 SQLite `proxy_logs` 表（保留最近 2000 条），页面"代理日志"面板可查：

- **字段**：时间、入口(http/socks)、客户端、方法+目标、节点(#id+addr)、结果(ok=转发层成败)、HTTP状态码/隧道字节数、耗时、尝试次数、错误原因
- **语义**：`ok` 表示转发层成败（无节点/拨号全失败/鉴权失败=false）；目标或上游返回的错误响应（如 502）属转发成功、`status` 列如实显示
- **采集**：三个入口 handler 统一 defer 落日志，覆盖所有返回路径；异步通道(4096)+单 writer 落库，通道满丢弃，不阻塞转发
- **开关**：`proxy.log_enabled`（运行配置，页面可关）；筛选：结果/入口/目标/节点/客户端模糊搜索；分页 20/页
- API：`GET /api/proxylogs?result=&entry=&q=&limit=&offset=`

### 4.6 轮询调度（Scheduler）

按状态分频轮询，`next_check_at` 驱动，单调度循环 + 到期批量投喂 worker 池：

| 状态 | 默认复核间隔 | 说明 |
|---|---|---|
| unverified | 每轮必验（轮周期默认 60s） | 新节点尽快转正 |
| available | 10min（任一节点到期即触发） | **全量复核**：检查所有可用节点（分批执行），掉的及时踢出 |
| unavailable | 60min（任一节点到期即触发） | **全量复活探测**：检查所有不可用节点（分批执行）；保留 5 小时后物理删除（期间兼作去重黑名单） |
| runtime 复核插队 | 立即 | 代理模块反馈的 suspect 节点优先验 |

- 每轮验证上限 `max_checks_per_round`（默认 500）防止节点量大时一轮跑不完/打爆本机带宽。
- 支持 Admin 手动触发：全量一轮 / 只验某状态 / 只验指定节点。
- 验证流量与业务转发流量互不阻塞（独立 worker 池）。

---

## 5. 管理接口（Admin）

REST `127.0.0.1:9090` + 内嵌 Web 单页（无独立前端工程）：

| 方法/路径 | 功能 |
|---|---|
| `GET /api/nodes?state=&type=&source=&q=&page=` | 节点列表/筛选/搜索 |
| `POST /api/nodes` | 手动添加（单个或批量文本） |
| `DELETE /api/nodes/{id}` | 删除节点 |
| `POST /api/nodes/{id}/check` | 立即验证指定节点 |
| `GET /api/stats` | 三态数量、可用率、今日拉取/积分消耗、入口请求量、Top 延迟 |
| `POST /api/fetch/{source}` | 手动触发拉取（quake/manual…），返回 task_id |
| `POST /api/validate` | 手动触发验证轮（可带 state 过滤），返回 task_id |
| `GET /api/tasks?limit=` | 任务执行记录（排队/执行中/历史）+ 队列状态 |
| `GET /api/config` / `PUT /api/config` | 查看/热更新**全部运行配置**（代理：鉴权/策略/超时/重试/粘性/兜底；轮询：周期/复核间隔/保留期/上限/并发/验证超时/匿名度探测/验证目标；Quake：开关/token/dork/周期/页大小/预算）。保存即生效（copy-on-write 原子快照）并写入数据库（页面设置的 token 落库、库文件 0600；env 兜底解析值不自动落库）。监听地址支持页面热迁移；storage/log 为启动项，仅可选 yaml 承载 |
| `GET /api/exitip` | 通过当前池子实际出网一次，返回当前出口 IP（自检"我现在是谁"） |

Web UI 布局（2026-12-10 调整）：**顶部导航**=标题+logo+入口信息+「运行配置」「任务执行」「代理日志」三个弹窗按钮（配置与两个列表均不平铺主页面）；**操作工具栏**按职能分组=「数据导入」（拉取 Quake/导入节点）+「节点校验」（验证一轮/复核可用/验证未验证/自检出口 IP）；**运行配置面板**四组=代理配置（含选路策略/rotate_every/监听/鉴权/选路过滤）、轮询配置、Quake 拉取（含 API token）、管理面；统计卡片、维护状态行、节点表格（筛选+匿名性+地区+最近可用列+行内操作）。页面编辑保存即生效。

Admin 同样默认仅绑定本机；若 bind 非本机地址则强制 token 鉴权。

**Admin token 会话（2026-12-10 修复自锁 bug）**：凭证接受三种形式——`X-Admin-Token` 头、`?token=` 查询参数、`ipproxy_admin` cookie（host 级跨端口共享、SameSite=Strict 防 CSRF，Admin 热迁移换端口后不丢）。页面保存 token 时同步写 cookie（修复"设完 token 后页面请求不带凭证全 401 自锁"）；无 cookie 遇 401 时弹 token 输入框，输入后写 cookie 进入。token 填 `off` 清除并过期 cookie。

---

## 6. 配置分层（2026-12-10 用户定稿）

### 6.1 可选 config.yaml —— 仅存储与日志（不附带，零配置启动；写则改后需重启）

```yaml
storage:
  sqlite_path: ./data/pool.db

log:
  level: info
  file: ./data/ipproxy.log
```

监听地址（http_listen/socks_listen/admin.listen/admin.token）已于 2026-12-10 迁入运行配置（数据库），页面可改、**热迁移无需重启**（见 6.3）。storage 路径是配置库自身所在、log 是启动期打开的文件句柄，二者不可自举热迁移，保留 yaml。

### 6.2 运行配置 —— 全部存数据库，页面维护

代理鉴权/策略/超时/重试/粘性/兜底、轮询周期/复核间隔/保留期/上限/并发/验证目标/匿名度探测、Quake 开关/dork/周期/页大小/预算等，全部存 SQLite `meta` 表 `runtime_config` 键（JSON）：

- **默认值兜底**：库中无记录时用内置默认值（DefaultRuntime）并写库；
- **一次性迁移**：首次启动若库中无记录而旧版完整 yaml 有运行项，自动迁移入库，此后 yaml 运行项被忽略；
- **页面保存**：校验 → Live 原子快照即时生效 → 写库；重启从库恢复；
- **token 管理**：页面显式设置的 token 落库（库文件 0600）；QUAKE_TOKEN 环境变量仅在库中 token 为空时启动兜底，解析值不自动落库（TokenFromEnv 标记）；
- 数据库加载用"默认值预置 + JSON 覆盖"，显式 false 不会被默认值吞掉。

### 6.3 监听地址热迁移（2026-12-10 新增）

可行性结论：监听器虽为启动期绑定，但可安全换绑——**先绑新监听再关旧监听**（零接受间隙）；已建立的隧道/连接不受影响（hijack 连接不被 `http.Server.Shutdown` 追踪，SOCKS 连接独立 goroutine）。

- 触发：页面保存含监听变更的 PUT → 预绑定新地址（端口占用等问题生效前暴露）→ live 更新 → `proxy.Rebind()` / `admin.rebind()`；任一步失败**回滚配置与监听**
- 安全闸：非回环代理监听强制入口密码、非回环 Admin 监听强制 admin token，否则 400（防开放代理/开放管理面）
- Admin 地址变更后 PUT 响应带 `admin_listen`，页面提示并 3s 自动跳转新地址
- 旧 yaml 的监听值首次启动自动迁移入库

---

## 7. 代码结构（Go 方案）

```
ip_proxy_version2/
├── docs/design.md
├── cmd/ipproxy/main.go          # 启动、装配、信号处理
├── internal/
│   ├── config/                  # YAML 加载、env 覆盖、热更新
│   ├── pool/                    # 节点模型、SQLite store、状态机
│   ├── proxy/
│   │   ├── http_listener.go     # HTTP 正向代理 + CONNECT
│   │   ├── socks_listener.go    # SOCKS5 入口
│   │   ├── dialer_http.go       # http/https 上游拨号
│   │   ├── dialer_socks.go      # socks5 上游拨号
│   │   ├── selector.go          # 调度策略 + session/node 用户名路由
│   │   └── feedback.go          # runtime failure → 维护模块插队复核
│   ├── maintainer/
│   │   ├── scheduler.go         # 分频轮询
│   │   └── validator.go         # 并发验证 worker
│   ├── source/
│   │   ├── source.go            # Source 接口
│   │   ├── quake.go             # Quake 拉取 + 积分预算
│   │   └── manual.go            # 手动导入解析
│   └── admin/
│       ├── api.go               # REST
│       └── ui/                  # embed 单页
└── Makefile
```

## 8. 里程碑

| 阶段 | 内容 | 验收 |
|---|---|---|
| M1 | pool store + 手动导入 + validator + HTTP 入口 + round_robin | 导入一批节点，验证分态，Burp 配 127.0.0.1:28888 能正常出网且出口 IP 变化 |
| M2 | SOCKS5 入口 + 全协议桥接 + Quake 源 + Admin API/UI | Proxifier 配 SOCKS5 正常；Quake 拉取→验证→可用全链路跑通 |
| M3 | sticky/session 路由 + latency 策略 + runtime 反馈闭环 + 复活机制 + 统计完善 | 登录态目标 IP 不漂移；死节点 5min 内被踢出；积分消耗可视 |

## 9. 安全与合规注意

- 入口/Admin 默认仅本机监听；对外暴露必须开鉴权，杜绝开放代理。
- 本工具服务于**已授权**的测试任务出口调度；验证目标仅限无害回显服务，不内置任何扫描/攻击行为。
- Quake token 只走 env 或本地配置，日志与 API 响应中脱敏。
- 透明代理默认拒绝（reject_transparent），防止真实 IP 经 X-Forwarded-For 泄漏到目标。
- 如需 Docker 部署：先列出所需基础镜像与用途，经确认后按 bountyteam 流程推送阿里云仓库。

## 10. 决策记录（2026-12-09 用户确认）

1. **技术栈**：Go。
2. **默认调度策略**：round_robin；sticky/node 钉死通过入口用户名路由随时切换。
3. **Quake dork**：`service:socks5 AND country: "CN" AND response:"No authentication"`（免认证 socks5，国内节点）；积分预算默认每日 ≤10 次查询。
4. **Web UI**：v1 即交付内嵌管理页。
5. **部署形态**：先本机（macOS）启动验证，跑通后再议其他部署方式。
6. **不可用节点处置**：保留 5 小时（`unavailable_retention: 5h`；初版确认 5 天，2026-12-09 晚用户修订为 5 小时），期间作为去重黑名单拦截重复拉取/导入，到期物理删除；不设复活次数上限，窗口内持续低频复活探测。
7. **匿名度标签（2026-12-10 新增）**：验证时检测高匿/普匿/透明三级并打标（明文 HTTP 头部回显 + 直连基线差分 + 真实 IP 比对）；透明默认判不可用，普匿/高匿仅打标签。
8. **页面化配置（2026-12-10 新增）**：代理配置与轮询配置（含 Quake 拉取参数）全部在 Web 页面编辑，保存即生效（Live 原子快照）并写入数据库；监听地址等启动项页面只读。
9. **地区标签（2026-12-10 新增）**：按国家打标，中国补省份城市；ipip 验证回显为权威源（出口 IP），Quake location 为初始源（节点 IP）；支持国家筛选。
10. **任务系统（2026-12-10 新增）**：拉取/验证等全部任务化，单任务串行、所有任务排队执行，执行数据落库（tasks 表，保留500条），页面任务面板可查排队/执行中/历史。任务名标注触发来源（定时/手动/反馈/导入/拉取），轮询按状态拆分为未验证首检/可用节点复核/不可用复活探测三类独立任务；**可用复核与复活探测每次均全量检查该状态所有节点**（用户修订，替代仅验到期节点；到期时间仅决定触发时机）。
11. **配置分层（2026-12-10 新增）**：config.yaml 只保留启动项（初版含监听，后依决策16/20 收敛为仅 storage/log 且可选），其余运行配置全部存数据库（meta 表 runtime_config，默认值兜底），页面修改写库即时生效、重启从库恢复；首次启动自动从旧版完整 yaml 一次性迁移；env token 不落库。
12. **选路候选池过滤（2026-12-10 新增）**：代理可配置只从哪些可用节点选路——国家/城市/匿名度三条件（proxy.selection），页面配置热生效；无匹配503；node 钉死绕过。
13. **代理日志（2026-12-10 新增）**：每请求/隧道转发记录落库（proxy_logs，保留2000条），页面面板可查可筛选可分页；异步落库不阻塞转发；proxy.log_enabled 页面可关。
14. **池空直连兜底（2026-12-10 修订）**：移除未验证节点兜底开关；池空时本机直连转发（日志标"本机直连"）；过滤无匹配但池非空仍503防绕过地区限制。
15. **选路延迟筛选（2026-12-10 新增）**：proxy.selection.max_latency_ms，只选延迟≤阈值的可用节点（无延迟数据排除），页面可配热生效。
16. **监听地址页面化热迁移（2026-12-10 新增）**：http/socks/admin 监听与 admin token 迁入数据库；先绑新再关旧零间隙换绑、失败回滚、非回环强制鉴权；config.yaml 仅剩 storage/log。
17. **Admin token 会话修复（2026-12-10）**：修复设 token 后页面自锁 401——cookie 会话（host 级跨端口）+ 401 弹 token 输入框；凭证三形式：头/查询参数/cookie。
18. **密钥置空修复（2026-12-10）**：入口密码/admin token 原空串被当"不修改"忽略导致无法置空；语义改为缺省=不修改、显式空串=清除（off 保留为别名）；页面加"置空"勾选框防误清；非回环监听置空仍被安全闸拒绝。
22. **版本与制品（2026-12-10）**：当前版本 0.0.2-beta（Makefile VERSION 注入 banner/-version）；制品文件名带版本号，每平台附 zip/tar.gz（含 README）与 SHA256SUMS 校验和。
21. **页面 token 与 UI 分组（2026-12-10）**：Quake token 页面配置落库（0600），env 降为空值兜底；UI 调整：导入按钮成组、校验按钮成组、策略移入代理配置、任务/日志列表按钮上顶部导航。
20. **零配置交付（2026-12-10）**：删除 config.yaml/config.example.yaml，裸二进制全默认启动；yaml 仅为可选的 storage/log 覆盖项（-config 指定）。
19. **匿名度三标签修复（2026-12-10）**：原 httpbin.org/headers 剥离 Via/XFF 导致全池只打高匿；换 httpbingo.org 明文 http + 分类 v3 跳数差分（抗边缘追加与多出口 NAT）；旧默认 URL 启动自动迁移；对照实验验证高匿/普匿/透明三态均可产出。
