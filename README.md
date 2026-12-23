# Zorvyn 监控助手 (Zorvyn Monitor)

面向**授权目标**的轻量级自动化攻击面监控与资产变动感知平台（EASM & EDU 教育资产监控），采用 **Go 单二进制 + 纯 Go SQLite + 内嵌 Vue 3 控制台**架构，零外部数据库依赖，开箱即用。

---

## 核心特性

### 1. 多维资产发现与防误报引擎
- **多源被动采集**：内置 10 个免 Key 免费被动源（IP138、URLScan、RapidDNS、crt.sh、HackerTarget、Anubis、AlienVault、CertSpotter、Wayback、SubdomainCenter），可选接入 Subfinder CLI 及 FOFA / 奇安信 Hunter / 360 Quake。
- **主动探测与门户深挖**：内置常见前缀探测、子域排列变异、JS/LinkFinder 递归提取、TLS SAN 扩展与门户 2 级爬取。
- **TUN Fake-IP 穿透与泛解析过滤**：自动识别代理软件 TUN 模式下的 `127.x.x.x` / `198.18.x.x` Fake-IP 并通过 AliDNS / DNSPod DoH 核验真实公网解析；通过 3 点并发随机子域探测过滤单 IP 及轮询型泛解析噪音。

### 2. 智能资产变动感知（Diff & 告警）
- 自动追踪新发现资产、上线/下线状态切换、IP/CNAME 变更、网页标题与 DOM 骨架变更、TLS 证书临期预警及悬空 CNAME（接管风险）检测。
- 支持配置 Webhook 实时推送与每日定时巡检摘要。

### 3. 边缘资产区分（行列表视图）
- 自动识别并按关注度评分归类 6 类边缘资产：**测试与旧系统**、**非标端口**、**业务入口**、**设备与 IoT**、**云托管/存储**、**二级/附属**。
- 支持按分类下钻、在线过滤、已确认/忽略管理与 HTML 巡检报告 / CSV 台账导出。

### 4. EDU 教育资产中心
- 内嵌 **31,531 所**院校及教育单位名录（含 **4,521 个**自带官网域名），支持按大学/中学/小学/幼儿园/教育厅局及省份浏览建档。
- 支持 **CSV / TXT 批量导入自定义学校名单**（持久化至 SQLite）。
- 自动识别学校官网域名时并发抓取首页 `<title>`（支持 GB18030/GBK 转码），直接核验并展示候选域名真实标题，降低误建档风险。

### 5. 自动化视觉快照
- 调用本机 Edge / Chrome 无头模式（`--virtual-time-budget` 等待 SPA/JS 渲染）生成站点视觉快照，内置纯白/纯黑空白图检测与灯箱原图放大查看。

---

## 快速开始

### 环境要求
- Go 1.22+（推荐 Go 1.24+）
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

# 4. 启动服务（默认监听 :8088）
./zorvyn-monitor -addr :8088 -concurrency 24
```

访问 `http://127.0.0.1:8088` 即可打开监控控制台。

### 启动参数

| 参数 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `-addr` | `:8088` | HTTP 监听地址 |
| `-db` | `zorvyn-monitor.db` | SQLite 数据库文件路径 |
| `-concurrency` | `8` | 并发探测协程数（建议 `16`~`24`） |
| `-password` | `""` | 可选 Web Basic Auth 访问密码（公网部署强烈建议开启） |

---

## 目录结构

```text
zorvyn-monitor/
├── main.go                 # 入口、内嵌前端资源、Basic Auth 中间件
├── internal/
│   ├── api/                # REST API 路由与处理器
│   ├── collector/          # 被动/主动发现、DoH Fake-IP 穿透、指纹识别、视觉快照
│   ├── diff/               # 资产变动智能 Diff 引擎
│   ├── edu/                # 31,531 所 EDU 学校库、域名识别与首页标题核验
│   ├── model/              # 核心数据模型
│   ├── notifier/           # Webhook 与每日摘要通知
│   ├── plugin/             # 被动源与空间测绘插件管理
│   ├── scheduler/          # 定时巡检与并发任务调度
│   └── store/              # 纯 Go SQLite 持久化层
└── web/
    └── index.html          # Vue 3 + Tailwind 单页监控控制台
```

---

## 免责声明

本项目仅用于**已获得明确授权的目标资产安全监控、自查与资产台账管理**。请严格遵守当地法律法规，勿将本工具用于任何未经授权的网络探测行为。
