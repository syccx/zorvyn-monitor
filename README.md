# Zorvyn 监控助手 (Zorvyn Monitor)

面向**授权目标**的轻量级自动化攻击面监控与资产变动感知平台（EASM & EDU 教育资产监控），采用 **Go 单二进制 + 纯 Go SQLite + 内嵌 Vue 3 控制台**架构，零外部数据库依赖，开箱即用。

---

## 核心特性

### 1. 多维资产发现与防误报引擎
- **多源被动采集（无 FOFA 也能自主发现）**：默认开启多路免 Key 被动源直连（IP138、URLScan、RapidDNS、TH-C、ScanMalware、ShodanCT、SubdomainCenter、CertSpotter，以及内置原生限速直连客户端 `HackerTarget-API`），均带全局令牌桶限速与 429/503 指数退避；旧的 `hackerTargetPlugin`、crt.sh、Anubis、Wayback 等保留为 `enable_legacy_passive` 兼容开关，另可选接入 Subfinder CLI、OTX（配置 Key 后开启）及 FOFA / 奇安信 Hunter / 360 Quake。前端「插件与设置」拆分为 **运行与巡检、插件管理、测绘与密钥、探测与发现、告警与日报、生命周期与维护** 6 个子页；插件列表由后端 `GET /api/plugins` 下发，支持在 `plugin_overrides` 中逐源单独启停（优先级高于 `enable_legacy_passive`，未填 Key 的源即使单独打开也不会空跑），并保留未保存修改提醒。
- **主动 DNS 推演与门户深挖**：约千词通用业务前缀探测、角色兄弟/编号互换（`role5-sams`、`nc <-> self` 等）、移动端 `m_` 与管理/平台词缀变体、通用词干 `-lab` / `+gl` 保留预算组合、嵌套子域前缀与共享公网 IP 的 IP138 反查；叠加 JS/LinkFinder 递归提取、TLS 证书 SAN 扩展与官网门户 2 级爬取。DNS 候选解析遇到瞬时超时会自动绕过短时负缓存重试一次。
- **跨轮候选反馈（防被动源抖动丢资产）**：把每轮实际探查过的候选名（含非标端口尝试过的裸域名）持久化到 `seen_hosts`；下一轮自动反哺历史裸候选进入复探，避免某个被动源本轮超时未返回就让原本在线的业务资产掉出候选集。
- **TUN Fake-IP 穿透与泛解析过滤**：自动识别代理软件 TUN 模式下的 `127.x.x.x` / `198.18.x.x` Fake-IP 并通过 AliDNS DoH 核验真实公网解析；泛解析区需**两个独立随机标签解析结果相交**才注册，过滤单 IP 及轮询型泛解析噪音，并识别嵌套泛解析区（如 `*.tsgvpn2.example.edu.cn`）。
- **高负载下 HTTP 探测韧性**：CNAME 查询异步非阻塞（不再让每个 worker 空等 2.2s 拖垮并发槽位）；全局 TCP 拨号平滑限速抑制多目标并发 SYN 微突发丢包；强 HTTPS 登录页（含密码框）直接采信跳过冗余 HTTP 探测；`ProbeHosts` 主批次排空后追加一轮低并发二次补探（覆盖首轮 SYN 超时丢包与 DNS 不确定的主机）。非标端口扫描带失败 TCP 预检二次复测，并按确定性字典序选取每个 `IP:port` 下的 vhost 列表。

### 2. 智能资产变动感知（Diff & 告警）
- **首次扫描零告警（含泛解析区汇总）**：首次巡检只建立资产基线，不生成任何资产变动事件（包含 `WILDCARD_ZONE` 汇总事件也在后续巡检才生成）；后续巡检才进行增量 Diff。
- **强降噪规则**：
  - 标记「已确认/忽略」的资产不再触发 Diff 事件，也不计入 24h 变动数与变动时间线；
  - 严格区分 DNS 权威 NXDOMAIN 与超时/网络抖动（后者不误判下线），离线需连续 2 轮确认；
  - 标题自动归一化动态票据/时间戳并需连续 2 轮一致才告警，DOM 结构变更同样两轮确认；
  - 过滤 CDN IP 轮换与任何 `127.x` / `198.18-19.x` Fake-IP 引起的 IP_CHANGE（启动时自动清理一次历史 Fake-IP 噪声事件）；小型（≤3 个 A 记录）轮询 DNS 池的零散单 IP 应答自动并入稳定池，不会因两次相邻查询不相交就清空池子触发假 `IP_CHANGE`；
  - **跨轮防抖动保持**：上一轮为有效业务（`live`/`auth`）的资产，本轮仍通 HTTP 但返回单轮网关噪声页（`proxy_default` 488、`unconfigured` 404、`soft_404`）时，保持上一轮业务指纹与有效在线状态一轮（不刷假变更事件）；若连续第 2 轮仍返回相同噪声页则接受真实状态变化；
  - **补录型新资产抑制**：只要裸域名在既往扫描中已被观察过（存在于 `seen_hosts` 或历史资产表），后续轮次即使新枚举出它的非标端口也不再重复发 `NEW_ASSET` / `EXPOSURE_RISK` 补录提醒；真正从未见过的新主机名仍正常告警。
- **空间测绘非标端口保留**：FOFA / Hunter / Quake 返回的 `host:port` 端口信息不再被截断，直接探测入库。
- **边缘噪声免打扰**：`proxy_default`、WebVPN 外部映射、`unconfigured` 及 WAF 拦截/软 404 之间的状态抖动默认不触发 `NEW_ASSET` / 上下线 / 状态码与标题变动告警；正常业务页与网关默认/软 404 噪声页之间的往复抖动（如 `200 <-> 488` 默认页）同样抑制，而真实的 `200 -> 503` 后端故障或持续变更仍会告警；新出现未授权服务或敏感端口 Banner 服务通过 `EXPOSURE_RISK` 精准提醒。
- **离线资产生命周期管理**：连续 N 轮无解析（默认 6 轮）自动进入休眠（每 6 轮低频复探一次）；支持一键清理离线非星标资产及自动按天数清理离线资产。
- **重建基线**：支持一键清空指定目标历史变动、保留星标/备注/测试状态/忽略标记并立即重新建立基线。
- **Webhook 精细推送**：支持按事件类型订阅、最低严重级别过滤（info/warning/critical），支持飞书 / 钉钉「加签」Secret（HMAC-SHA256 自动签名）。

### 2.1 AI 智能分析：按学校写人话总结（不再罗列原始事件）
- **按学校为单位**：巡检结束后与每日日报都会先把原始事件按授权目标（学校）聚合成一张事实清单（新增多少、哪些下线、几处高危暴露、资产总量），**每个学校单独推一条**，不再把上百条原始事件平铺截断成「其余 N 条请在 Web 看板查看」。
- **AI 撰写**：配置 OpenAI 兼容接口（`ai_base_url` / `ai_api_key` / `ai_model`，兼容 DeepSeek、Qwen 兼容模式、Kimi、OneAPI 等）后，由大模型把事实清单写成「结论 + 2~4 条要点」的人话简报（强制无 Markdown、无编造、限长），提示词见 `internal/ai/prompt.go`。
- **无 AI 也能用**：未配置或调用失败时自动降级为规则化汇总（按学校分条 + 计数 + 代表样例 + 处置建议），同样不会退化成原始事件清单。
- **推送通道**：优先用目标自己的 Webhook，未设置时用「每日日报 Webhook」；支持企微群机器人（markdown 4096 字节硬保护）/ 飞书 / 钉钉（含加签）/ 通用 Webhook；非 http(s) 地址会直接报错，不会发出无效请求。
- **相关接口**：`POST /api/ai/test`（连通性测试）、`POST /api/digest/send`（按学校推送日报，返回推送份数）。

### 2.2 误报治理：DNS 解析失败 ≠ 资产下线
- **多解析器交叉核验**：系统解析器（OS Resolver）查询失败（超时 / SERVFAIL / NXDOMAIN）时，不再直接判定域名消失，而是自动向 AliDNS / DNSPod DoH 公共解析器交叉核验；**只有全部可达解析器一致返回 NXDOMAIN** 才认定域名确实不存在；只要有一个解析器给出 A 记录即以公共解析结果为准；解析器之间分歧或全部不可用时标记为「解析不确定」，保留资产上一轮状态，绝不产生离线告警。
- **批量不可达聚合告警**：同一轮内同时不可达的资产达到 20 个时，逐条离线告警会被折叠为**一条**聚合事件（主机名显示为「(本轮批量不可达)」），提示「疑似权威 DNS / 网络解析异常而非真实下线，请优先核查目标域的 NS 服务器可用性」，避免一次 DNS 抖动刷出上百条假离线。
- **泛解析区域识别（零删除、不改用户忽略标记）**：除根域 3 点随机探测外，系统还会按「候选子域的父级区域」逐个探测（仅探测候选数 ≥2 的区域，控制额外 DNS 开销）。命中泛解析的名字（例如 WebVPN 网关 `*.tsgvpn2.example.edu.cn` 下的一百多个随机子域）标记为 `wildcard` 状态，**新名字不入库、不产生 NEW_ASSET 告警**；台账中已存在的同名资产**仅被标记 `service_state=wildcard`**（Diff 引擎与前端将其视为非告警噪声折叠展示），**不改动 `ignored` 用户标记，也不删除资产行、IP、标题、星标、备注或任何历史事件**——后续若不再命中泛解析会自动恢复正常分类。区域本身按 `WILDCARD_ZONE`（info）事件每周最多汇总一次。
- **旧版误判事件一次性清理**：启动时自动清理旧版二进制写入的离线告警（文案为「原状态码 N」）及与之配对（72 小时内、旧版 `HTTP ...` 格式）的恢复事件；新版格式（`https [200]`）的真实事件不受影响。

> 场景示例：某高校目标域 `target-a.edu.cn` 的权威 NS（`192.0.192.8` / `192.0.192.18`）从公网 TCP/UDP 53 直连超时，导致本地解析器间歇性整域解析失败，旧逻辑据此写出大量「资产离线」误报。此外目标域对**部分或新增子域返回内网兜底地址 `10.10.99.145`**（公网不可达的内网泛解析），这属于「解析到内网 IP、公网不可达」而非「域名不存在」：新版保留其解析 IP，仅在连续不可达确认后才判离线，不再把整域的批量解析异常刷成几十上百条假离线。

### 3. 边缘资产精准探查与互斥分类
- **互斥主分类（11 类 + 常规主页）**：**设备与物联网**、**数据库与中间件**、**运维与 DevOps**、**测试与旧系统**、**VPN 与远程接入**、**关键业务入口**、**非标端口服务**、**云托管与存储**、**业务应用系统**、**二级单位与附属**、**内网映射暴露**（常规主页/学院宣传门户归入「常规业务与主页」）。每个资产只归属一个主分类，其余特征收敛为**风险/特征多标签**（密码框、堆栈泄露、老旧组件、站群异类、通用 Favicon、证书异常、未授权风险等）。
- **服务状态机（ServiceState）与「有效在线」**：将 HTTP 传输层可达（`online`）与业务有效在线（`effective_online`）分离，细分为 `live`（正常业务）、`auth`（认证保护/401）、`intranet_published`（内网映射受限/483 提示页）、`block`（WAF/裸 403 拦截）、`proxy_default`（Squid/反代默认响应）、`soft_404`（软 404/默认页）、`unconfigured`（非法域名/网关未绑定）、`error`、`banner`（非 Web TCP 服务）、`webvpn_external`（WebVPN 外部映射）、`offline`。总览 KPI 与目标在线率默认使用有效在线，避免把拦截页当存活资产。
- **共享反代 / 网关基线去噪**：对同一 IP 承载 ≥5 个域名的共享入口，自动使用随机无效 `Host` 头发送基线请求，与基线响应一致的域名标记为 `proxy_default`；识别「非法域名」等网关未绑定页及高扇出共享 CNAME 接入网关。
- **标题编码与图标指纹增强**：自动识别并转码 GB18030/GBK、Big5、UTF-16、Windows-1252，修复 UTF-8 乱码与 HTML 实体（`&amp;`/`&nbsp;` 双重转义），按 rune 安全截断；Favicon 优先从 HTML `<link rel="icon">` 解析（兼容属性顺序、相对路径、`data:` 内联 base64），拒绝把伪 200 HTML 错误页当图标哈希。
- **浏览器请求特征与 UA 复测**：默认携带 Chrome UA、`Accept`、`Accept-Language` 请求头；遇到 412/418/429 或疑似 WAF/挑战页（可配置 `enable_ua_recheck`，默认开启）自动以完整浏览器指纹复测一次。
- **确定性非标端口与非 Web 服务探测**：
  - 非标端口按「星标 > 在线 > IP 扇出小 > 域名字典序」确定性排序，支持 `port_scan_level`（`standard` 30 端口 / `extended` 48 端口）、`port_scan_host_limit`（范围 `10~500`，默认 `120`）与 `port_vhost_limit`（范围 `1~32`，默认 `24`）；同 `IP:port` 先做一次 TCP 预检去重，开放后再做 HTTP Host 虚拟主机探测与 HTTPS 回退。
  - 非 Web 只读握手探测（`enable_banner_probe`，**默认关闭**，仅限已获授权目标）：支持 `21(FTP)`、`22(SSH)`、`3306(MySQL)`、`3389(RDP)`、`6379(Redis)` 协议 Banner 提取；发现 Redis `PING` 返回 `+PONG`（未授权可执行命令）标记 `unauth_risk` 并触发 **`EXPOSURE_RISK`（critical）** 事件与 Webhook，MySQL/RDP 等敏感服务暴露产生提示。
- **站群异类与 WebVPN 外部映射过滤**：自动识别站群中的「异类」框架/应用（标签 `outlier`）；识别 WebVPN 编码的外部互联网网站映射（如 `app-xxx-com-s-111.tsgvpn...`），不计入自有资产总数、有效在线与边缘资产 KPI，不触发新资产刷屏告警和自动截图。
- **内网映射暴露专题**：识别返回 483「内网资源访问提示 / 请使用 VPN」的内网映射资产，打上 `intranet_exposed` 标签并归入「内网映射暴露」专属分类与独立查询接口（`GET /api/assets/intranet-exposed`）。
- **人工修正、批量忽略与离线重算**：
  - 详情抽屉支持人工指定分类（`PUT /api/assets/{id}/classification`），锁定后所有后续巡检与重算均保留人工分类（数据库事务层保证）；
  - 支持按同标题、同 CNAME、同服务状态、同分类一键批量忽略（`POST /api/assets/batch-ignore`，字段白名单防注入）；
  - 服务启动时自动一次性离线回填存量资产分类与标题清洗（无需重新扫描即可生效）；设置页可随时点击「离线重算边缘分类」或调用 `POST /api/maintenance/reclassify`。
- **新增 API**：`GET /api/edge/meta`（分类与服务状态元数据）、`GET /api/assets/intranet-exposed`、`PUT /api/assets/{id}/classification`、`POST /api/assets/batch-ignore`、`POST /api/maintenance/reclassify`。

### 4. EDU 教育资产中心
- 内嵌 **31,531 所**院校及教育单位名录（含 **4,521 个**自带官网域名），支持按大学/中学/小学/幼儿园/教育厅局及省份浏览建档。
- 支持 **CSV / TXT 批量导入自定义学校名单**（持久化至 SQLite）。
- 自动识别学校官网域名时并发抓取首页 `<title>`（支持 GB18030/GBK 转码），直接核验并展示候选域名真实标题，降低误建档风险。

### 5. 自动化视觉快照
- 调用本机 Edge / Chrome 无头模式（`--virtual-time-budget` 等待 SPA/JS 渲染）生成站点视觉快照，内置纯白/纯黑空白图检测与灯箱原图放大查看。

---

## 快速开始

### 环境要求
- Go 1.26+（与 `go.mod` 一致）
- 本地已安装 Microsoft Edge 或 Google Chrome（仅视觉快照功能需要）

### 编译与运行

```bash
# 1. 克隆仓库
git clone https://github.com/<your-username>/zorvyn-monitor.git
cd zorvyn-monitor

# 2. 运行测试
go test ./...

# 3. 编译单二进制
go build -o zorvyn-monitor .
# Windows: go build -o zorvyn-monitor.exe .

# 4. 启动服务（默认仅监听本机回环 127.0.0.1:8088）
./zorvyn-monitor
# Windows: .\zorvyn-monitor.exe

# 如需局域网访问：显式监听所有网卡并建议同时开启访问密码
./zorvyn-monitor -addr :8088 -concurrency 24 -password "你的访问密码"
```

默认访问 `http://127.0.0.1:8088` 即可打开监控控制台（前端 Vue / 字体资源均已内嵌，无外网 CDN 依赖）。

### 启动参数

| 参数 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `-addr` | `127.0.0.1:8088` | HTTP 监听地址；默认仅本机可访问。显式改为 `:8088` / `0.0.0.0` 等非回环地址且未设 `-password` 时，启动日志会输出醒目安全告警 |
| `-db` | `zorvyn-monitor.db` | SQLite 数据库文件路径 |
| `-concurrency` | `8` | 并发探测协程数（建议 `16`~`24`） |
| `-password` | `""` | 可选 Web Basic Auth 访问密码（也支持环境变量 `ZORVYN_PASSWORD`，优先推荐环境变量避免进程列表泄露；局域网/公网暴露时强烈建议开启） |

### 新增核心功能与接口说明
- **全局跨目标搜索（FTS5 Trigram 加速）**：顶部常驻搜索框（快捷键 `Ctrl + K`），调用 `GET /api/search?q=<keyword>` 跨全部授权目标检索域名 / IP / 标题 / 备注并返回 Top 30。长度 ≥3 字符自动走 SQLite FTS5 `trigram` 倒排索引，短词或不支持 FTS5 的构建自动回退到转义 `LIKE` 检索。
- **测试状态标记、批量操作与列表外显**：通过 `POST /api/assets/{id}/test-status`（支持 `tested_safe` / `tested_vuln` / `retest`）标记并外显彩色徽章与备注摘要；**多维资产台账**与**边缘资产区分**的多选工具栏均提供一键「✓ 批量无漏洞」「↻ 批量待复测」「📝 批量备注」按钮。
- **单校按需巡检简报**：监控总览与 EDU 卡片新增「简报」按钮，调用 `POST /api/targets/{id}/briefing` 汇总近 7 天资产变动（优先使用已配置的 AI，不可用时自动降级为规则聚合），弹窗支持一键复制。
- **EDU 域名自动沉淀**：新建 EDU 目标时自动将核验后的学校与根域名写入 `custom_schools`，下次检索直接复用。
- **长稳运行与安全加固**：全局巡检并发队列（上限 3，排队实时显示进度，支持卡片一键「停止」取消 `POST /api/targets/{id}/cancel`）；删除/重建基线时即时取消在途巡检、清理内存防抖状态并防止写回孤儿资产；`runTargetReserved` 顶层 panic recover 兜底；扫描后异步 AI 推送与自动快照使用调度器生命周期上下文不被误取消；`probeIPLimiter` 超过 8192 项自动回收空闲桶；`recent_scan_runs_json` 持久化最近 30 条巡检记录；每日自动清理 90 天前事件与 >1 小时未引用的孤立快照（`.png`/`.jpg`）；Basic Auth 按 IP 防爆破限流（10 分钟内失败 10 次锁定 5 分钟并返回 `429`，支持 `-trust-proxy` / `ZORVYN_TRUST_PROXY=1` 信任本机反代头）；内置 `-healthcheck` 与 `GET /api/health` 供 Docker 健康检查使用。
- **已测资产变更自动待复测**：`tested_safe`（「已测·无漏洞」）资产发生实质内容/状态/上线/暴露变动时，自动翻转为 `retest`（「待复测」）并在事件摘要注明原因。
- **带宽、存储与维护优化**：全局启用 `gzip` 响应压缩（跳过快照与备份流）；新截图自动转码为 `JPEG (quality 80)` 并清理旧 PNG（兼容历史 `.png` 与 `Cache-Control`）；新增单事务批量更新接口 `POST /api/assets/batch-update`（支持覆盖/追加/清空备注、星标、忽略与测试状态）；「生命周期与维护」支持 `VACUUM` 真实空间回收与 `GET /api/maintenance/backup` 一键导出 SQLite 一致性热备。
- **通杀资产检测 V2（通用组件排查与预警，对应 Issue #3）**：独立「通杀检测」模块，内置 14 条高校与政企高发组件规则（泛微、致远、用友、若依、JeecgBoot、Shiro、Nacos、Swagger、海康/大华、蓝凌/通达、WebLogic、教务系统、DevOps、运维面板），支持：
  1. **存量秒查 & 临时试跑**：按指纹、标题、Favicon Hash、Server、Banner、域名、端口跨全库零发包筛选（支持 `OR`/`AND` 与 `exclude_keywords` 排除），支持未入库条件临时试跑及一键存为规则；
  2. **多路径只读核验 & 软 404 防误报**：每条规则支持最多 5 个只读 `GET` 路径（命中即短路），跳过二进制响应，命中时自动用随机不存在路径做软 404 对照，支持「全套高危规则体检」（12h 增量去重、总超时 5 分钟）、单条「清误报」、按学校聚合视图及规则 JSON 导入/导出/恢复默认；
  3. **巡检自动预警**：新上线或变更资产命中已启用规则时产生 `WATCHLIST_MATCH` 事件并按 `(rule, target, host)` 去重推送（`/api/watchlist/*`）。
- **待测工作台与高效审核流**：新增独立「待测工作台」（快捷键 `2`）按「通杀新命中 → 变更待复测 → 高关注边缘/登录/非标端口 → 证书/接管风险」自动排队，支持键盘极速清零（`J`/`K` 切换、`S` 无漏洞、`V` 有发现、`R` 待复测、`I` 忽略）；台账/边缘/通杀批量栏支持一键**复制 URL** 与导出 **URL.txt**；资产详情支持 **IP / CNAME / Favicon 跨校横向关联**（`GET /api/assets/pivot`）、一键「查全库同款 / 存为规则」、**快照变更前后对比**（`_prev.jpg`）与只读**页面静态线索**（API 路径、OSS/COS/OBS 存储桶、`.js.map`）；云托管子域接管库新增华为 OBS、七牛、百度 BOS、Vercel、Netlify、Azure Blob。
- **团队协作与告警降噪**：顶栏支持设置本地「操作人昵称」（`X-Zorvyn-Operator` 自动标记 `updated_by` 防撞车）；支持目标分组 `group_name`、巡检周期预设、常用排除模板与批量导入目标（`POST /api/targets/batch`）；新增「告警免打扰时段（Quiet Hours）」，静默时段内暂缓非 `critical` 即时推送（高危仍立即告警）。
- **FOFA 自定义端点**：设置页支持配置 `fofa_url`（默认 `https://fofa.info`，兼容如 `fofa.icu` 等自定义端点）与 `fofa_max_pages`，并提供 `POST /api/fofa/test` 连通性验证（错误自动脱敏 API Key）。

### Docker 与 GitHub Actions 部署
```bash
# 使用 Docker Compose 一键启动（内置 Chromium 与中文字体，非 root 运行）
docker compose up -d --build
```
- 镜像构建文件：[Dockerfile](Dockerfile)（多阶段 Go 1.26 → `debian:bookworm-slim`）与 [docker-compose.yml](docker-compose.yml)。
- CI / 自动发版：[.github/workflows/ci-release.yml](.github/workflows/ci-release.yml)（push/PR 自动执行 `go vet` 与 `go test`；推送 `v*` 标签自动交叉编译 Linux amd64/arm64 与 Windows amd64 发布 Release）。

### 安全与接口约定（本轮审计加固）
- **本机跨站写保护（CSRF）与 DNS Rebinding 防护**：非 GET/HEAD/OPTIONS 请求若携带跨站 `Origin` 或 `Sec-Fetch-Site: cross-site` 会被 403 拦截；默认无密码监听回环地址时校验 `Host` 白名单（`127.0.0.1` / `localhost` / `[::1]`），防范 DNS Rebinding 绕过。收到 `SIGINT` / `SIGTERM` 会优雅关闭 HTTP 并等待在途巡检收尾（最长 35s 宽限）。
- **设置与目标密钥脱敏**：`GET /api/settings` 对 `fofa_key`、`hunter_key`、`quake_key`、`otx_key`、`ai_api_key`、`digest_webhook_secret` 返回 `""` 并附带 `<key>_configured` 标记，同时脱敏 `source_proxy` 内嵌密码；`GET /api/targets`（及 `POST`/`PUT`）不再返回明文 `webhook_secret`，改由 `webhook_secret_configured` 标记。`PUT /api/settings`、`POST /api/digest/send` 与 `PUT /api/targets/{id}` 在更换接口地址/Webhook URL 而未提供新密钥时自动清除旧密钥，防止密钥外带。
- **测试接口防密钥外带**：`POST /api/fofa/test`、`POST /api/ai/test`、`POST /api/digest/send` 使用已保存 Key 时，强制要求请求接口地址与已保存地址同源（协议+主机+端口一致），否则返回 400。
- **请求体与静态文件防护**：全局写接口启用 `http.MaxBytesReader`（常规 1 MiB，`POST /api/edu/import` 4 MiB 且限制单次 5,000 行）；自定义字典路径 `prefix_wordlist_file` 限制在 `wordlists/` 目录内；`/screenshots/` 仅允许单段常规 `.png` 文件访问，禁止目录列举与符号链接。
- **SSRF 防护与无头截图安全**：`edu.ResolveDomain` 拒绝内网/回环/云元数据地址且禁用跨协议重定向；`ai.Client` 与 `notifier` 拦截链路本地云元数据地址并禁用重定向；无头截图使用 `ResolveRealIPs` 绕过 TUN Fake-IP 误杀、Linux `root` 自动启用 `--no-sandbox`、超时/取消时连同子进程树一并终止。
- **Webhook 官方加签与重试**：飞书按官方规范在请求 **JSON body** 中携带 `timestamp` 与 `sign`（HMAC-SHA256 key 为 `timestamp + "\n" + secret`、空消息签名后 base64）；钉钉将 `timestamp` 与 `sign` 放入 URL query（HMAC key 为 secret，base64 后 URL 编码）。渠道按 URL 主机名识别（`feishu.cn`/`larksuite.com`/`oapi.dingtalk.com`），带密推送遇网络错误、HTTP 429 或 5xx 自动重试一次（每次重算签名）。
- **事件服务端检索与分页**：`GET /api/events?paged=1` 支持 `page_size`、`offset`、`target_id`、`event_type`、`severity`、`q`（转义 `%`/`_` 字面匹配）并返回 `{"events": [...], "total": N}`；不带 `paged=1` 时保持返回 JSON 数组，另支持 `before_id` 游标翻页。
- **时间语义与清理准确性**：所有时间列统一以规范 UTC 格式存储（首次启动自动无损归一化历史 `+0800 CST m=...` 混合格式，避免 8 小时时区错位）。`last_seen_at` 严格表示「最后一次实际探活在线时间」（探测失败但 DNS 仍解析成功不会刷新它），「清理离线资产」按 `last_seen_at` 阈值清理，且永不删除星标、已忽略及 `wildcard` 泛解析占位资产。
- **分类与 KPI 口径统一**：资产分类在入库时持久化完成（读取接口不再每次全量重算）；`online=0` 的离线资产即使残留上次 `status_code=200` 也保持 `service_state='offline'` 且 `effective_online=0`；`wildcard` 资产 `effective_online=0`；「取消忽略」按真实在线与服务状态恢复 `effective_online`；总览 KPI 与目标汇总在线数统一使用 `effective_online`（SQL `GROUP BY` 聚合）。

### 目录结构补充
- `web/index.html` 为页面结构模板，`web/app.js` 为独立提取的 Vue 应用逻辑，`web/vendor/` 与 `web/fonts/` 为本地内嵌静态依赖。
- `internal/store/` 拆分为 `store.go`（资产读写与扫描入库）、`store_migrate.go`、`store_config.go`、`store_events.go`、`store_stats.go`、`store_classify.go`、`timeconv.go`。
- 历史数据库备份与旧二进制归档在本地 `backups/` 目录（已被 `.gitignore` 忽略，不入库、不随意删除）。

---

## 目录结构

```text
zorvyn-monitor/
├── main.go                 # 入口、内嵌前端资源、Basic Auth 中间件
├── internal/
│   ├── ai/                  # AI 客户端、按学校聚合的事实清单与人话总结（含规则化降级）
│   ├── api/                # REST API 路由与处理器（server.go + handlers_targets/assets/settings.go）
│   ├── collector/          # 被动/主动发现、DoH Fake-IP 穿透、指纹识别、视觉快照
│   ├── diff/               # 资产变动智能 Diff 引擎
│   ├── edu/                # 31,531 所 EDU 学校库、域名识别与首页标题核验
│   ├── model/              # 核心数据模型
│   ├── notifier/           # Webhook 与每日摘要通知
│   ├── plugin/             # 被动源与空间测绘插件管理
│   ├── scheduler/          # 定时巡检与并发任务调度
│   └── store/              # 纯 Go SQLite 持久化层（按迁移/配置/事件/统计/分类拆文件）
└── web/
    ├── index.html          # Vue 3 + Tailwind 页面模板
    ├── app.js              # 前端交互逻辑（服务端事件检索分页）
    ├── vendor/             # 本地内嵌前端库（无 CDN 依赖）
    └── fonts/              # 本地内嵌字体
```

---

## 免责声明

本项目仅用于**已获得明确授权的目标资产安全监控、自查与资产台账管理**。请严格遵守当地法律法规，勿将本工具用于任何未经授权的网络探测行为。
