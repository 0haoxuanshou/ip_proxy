<p align="center"><img src="docs/assets/logo.png" alt="ipproxy logo" width="120"></p>

# ipproxy — 代理池平台

> **免责声明**
> 本平台仅供已获得明确授权的安全测试与合规研究使用。使用者须自行确认测试目标在授权范围内，并遵守所在国家/地区的法律法规；严禁将本平台用于未授权访问、攻击或其他非法用途。代理节点来自第三方渠道，流量经其转发，平台不对节点行为作任何担保，请勿经本平台传输敏感数据。验证流量仅指向无害回显服务。因滥用或超授权使用产生的一切后果由使用者自行承担，开发者概不负责。

本机跑的一个代理池。客户端填一个固定地址就不用再动，出口 IP 的事它全包。想换 IP、想固定 IP、想钉死某个节点，改代理账号的用户名就行，插件一个不用装。单进程双模块：代理模块对外 HTTP 正向代理（含 CONNECT）+ SOCKS5，上游 http/https/socks5 混合桥接、失败自动换节点；维护模块 Quake 测绘拉取（带每日积分预算）+ 手动导入，分频轮询验证、三态管理，不可用节点保留 5 小时兼作去重黑名单。

| 入口 | 地址 | 用途 |
|---|---|---|
| HTTP 代理 | `127.0.0.1:28888` | Burp 上游代理、curl `-x`、扫描器 HTTP 代理 |
| SOCKS5 代理 | `127.0.0.1:28080` | Proxifier、浏览器、curl `--socks5-hostname` |
| Web 管理页 | `http://127.0.0.1:9090` | 节点、拉取、验证、任务、日志、运行配置，全在这一个页面 |

线上使用指南：<https://0haoxuanshou.github.io/ip_proxy/> · 安装包下载：<https://github.com/0haoxuanshou/ip_proxy/releases>

## 安装

从 [Releases](https://github.com/0haoxuanshou/ip_proxy/releases) 下载对应操作系统的**压缩包**（macOS / Linux 是 `.tar.gz`，Windows 是 `.zip`），包里就一个带版本号的二进制加一份说明，解压直接跑，不用安装、不用配运行环境。Release 里另附 `SHA256SUMS-<版本>.txt`，讲究的先校验再解压。下面命令以 0.0.2-beta 为例，版本号以实际 Release 为准：

```bash
# macOS（Apple Silicon；Intel 换 darwin-amd64）
tar -xzf ipproxy-0.0.2-beta-darwin-arm64.tar.gz
chmod +x ipproxy-0.0.2-beta-darwin-arm64
./ipproxy-0.0.2-beta-darwin-arm64

# Linux（ARM64 换 linux-arm64）
tar -xzf ipproxy-0.0.2-beta-linux-amd64.tar.gz
chmod +x ipproxy-0.0.2-beta-linux-amd64 && ./ipproxy-0.0.2-beta-linux-amd64

# Windows（PowerShell；或资源管理器右键解压）
Expand-Archive ipproxy-0.0.2-beta-windows-amd64.zip -DestinationPath ipproxy
.\ipproxy\ipproxy-0.0.2-beta-windows-amd64.exe
```

跑起来就完事。数据落在启动目录的 `./data/` 下——听句劝：固定一个目录跑，以后升级换二进制，节点和配置都不丢。

## 用户名路由（无需改插件）

入口鉴权开启后（管理页设了入口密码），代理账号的**用户名**即路由指令，密码为共享密钥：

| 用户名 | 行为 |
|---|---|
| `pool`（或任意普通值） | 默认策略（round_robin），轮着换出口 |
| `session-abc123` | 粘性会话：TTL 内同一 key 固定同一出口 IP（保登录态） |
| `node-42` | 钉死 42 号节点（调试/复现） |

Burp 上游代理账号、Proxifier 代理账号直接按上表填即可。密码没设的时候不鉴权，用户名路由也不生效——栽这跟头的人最多。

## 主页：池子和操作一屏全有

![管理页主页](docs/assets/main.png)

- **统计卡片**：可用 / 未验证 / 不可用节点数、平均延迟、今日 Quake 积分消耗、转发量。开工前扫一眼，心里有数。
- **数据导入**：拉取 Quake（测绘补弹药）、导入节点（粘贴文本，每行一个）。
- **节点校验**：验证一轮 / 复核可用 / 验证未验证 / 自检出口 IP——"我现在是哪个 IP 出去的"，点一下真出网告诉你。
- **节点表格**：状态、匿名度、出口 IP、地区、延迟、成功失败计数全列出来；行内验证 / 删除，筛选搜索分页。节点是死是活它自己验、自己踢、自己复活，不用你管。

## 运行配置：一个弹窗管全部

![运行配置弹窗](docs/assets/config.png)

- **代理**：选路策略与轮换粒度、入口密码（设了它用户名路由才生效）、选路过滤（国家 / 城市 / 匿名度 / 延迟）、监听地址（保存即热迁移，不用重启）。
- **管理面**：Admin 监听与 token。
- **轮询**：复核 / 复活节奏、验证并发与超时、验证目标、匿名度探测；透明代理默认直接毙——它会把你的真实 IP 带给目标。
- **Quake**：API token（存库）、测绘语句、拉取周期、每日积分硬上限。

页面改完保存即生效、写库，重启不丢。没有配置文件这回事，别找了。

## 任务执行：拉取验证排队跑，进度看得见

![任务执行弹窗](docs/assets/task.png)

所有拉取 / 验证都是任务：排队串行跑，来源徽章 + 类别名（"定时·可用节点复核""导入·未验证首检"），状态、执行数据（检查 / 通过 / 失败 / 清理）、耗时全落库。右上角按钮挂着排队 / 执行中徽章，不用点开也知道有没有活在跑。点了按钮没动静？先翻这里，九成答案在这。

## 代理日志：每条请求走了哪个节点，一查就知道

![代理日志弹窗](docs/assets/log.png)

时间、入口、客户端、目标、节点、结果、状态 / 流量、耗时、尝试次数，逐条可查；筛结果、筛入口、搜目标 / 节点 / 客户端。记住"成功"指转发层成败——目标回 502 不算代理的锅，别冤它。池空时走本机直连兜底，节点列会明晃晃写着"本机直连"：看到这四个字就停手补节点，别拿自己的脸接目标。

## 几句保命的话

- 只打**授权目标**。老规矩，不用多讲。
- 默认只听本机。要对外，先把入口密码和 Admin token 设上再改监听，顺序别反。
- 池空直连兜底会露你自己的 IP；选路过滤无匹配时宁可 503 也不直连——这是保你真实 IP 的设定，别手贱清条件。
- 验证流量只发无害回显服务（默认 myip.ipip.net / httpbin.org，ipify 国内不可达已弃用），别把验证目标指向你的测试站。
- Quake 查询消耗积分：每日硬上限默认 10 次，超限自动停拉。

---

## 开发

使用指南 HTML 版七页在 [docs/index.html](docs/index.html)（[快速开始](docs/quickstart.html) · [客户端接入](docs/clients.html) · [管理页](docs/admin.html) · [节点与验证](docs/nodes.html) · [API 速查](docs/api.html) · [排查 FAQ](docs/faq.html)），线上版 <https://0haoxuanshou.github.io/ip_proxy/>，本地浏览器直接打开也行，不用起服务器。设计文档：[docs/design.md](docs/design.md)。

### 跨平台发布

```bash
make release    # 当前 VERSION=0.0.2-beta；dist/ 产出六平台带版本号二进制 + 每平台打包(zip/tar.gz) + SHA256SUMS
```

纯 Go SQLite，CGO_ENABLED=0 交叉编译，Linux 静态链接零依赖。发布说明见 [dist/README.md](dist/README.md)。

### 本机构建与自测

```bash
make build                      # 产出 bin/ipproxy 与 bin/testupstream
./bin/ipproxy                   # 零配置启动，全默认

# 管理页导入 127.0.0.1:18081:socks5 和 127.0.0.1:18082:http，验证通过后：
curl -x http://127.0.0.1:28888 https://myip.ipip.net/json
curl --socks5-hostname 127.0.0.1:28080 https://myip.ipip.net/json
```

可选启动配置：仅当要改存储/日志路径或日志级别时才写一份 yaml（`-config` 指定，仅 storage/log 两项生效）；其余运行配置全部存数据库，页面维护、默认值兜底、重启不丢。

### 常用 API

```bash
curl http://127.0.0.1:9090/api/stats                    # 统计
curl "http://127.0.0.1:9090/api/nodes?state=available"  # 节点列表
curl -X POST http://127.0.0.1:9090/api/nodes -d '{"text":"1.2.3.4:1080:socks5"}'
curl -X POST http://127.0.0.1:9090/api/fetch/quake      # 触发拉取
curl -X POST http://127.0.0.1:9090/api/validate -d '{"state":"unverified"}'
curl http://127.0.0.1:9090/api/exitip                   # 自检当前出口 IP
```
