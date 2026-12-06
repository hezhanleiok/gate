# gate

自动检测 [VPN Gate](https://www.vpngate.net/) 的 **SSTP(TCP)** 节点可用性，用 Cloudflare Worker 实测出口 IP，并把结果发布到 GitHub Pages，供 edgetunnel 之类的项目当作「自定义优选 IP / 订阅」使用。

> 这是一个模板仓库：**你只需要 Fork、添加一个 Secret、手动跑一次**，不需要改代码。

---

## 特性

- 多源候选：VPN Gate 官方 API / 镜像 / 上一轮候选池 / 社区 fork 的节点池，覆盖量远大于单轮 API
- 只用 TCP 节点（VPN Gate 的 TCP 端口即 SSTP 端口），并发检测，支持多个检测 Worker 轮换
- Cloudflare Worker 返回真实出口 IP、ASN、机房/住宅属性、延迟
- 住宅/机房判定用**多信号投票**（Worker 标记 + ip-api 的 hosting/proxy + 机房 ASN 表 + 运营商关键字），并给出置信度
- 入口池只保留 Cloudflare 网段；支持用 `edge_hosts.txt` 固定「你自己实测过」的入口，避免被送到远机房
- 同时产出仪表盘（`index.html`）、结构化数据（`data.json`）、候选池（`pool.json`）和 4 份订阅文件
- 源站失败自动回退镜像；检测整体失败或成功率异常时**拒绝发布**，不会用空结果覆盖上一份订阅
- 所有配置走环境变量 / GitHub Secret，不写死域名

## 架构

```
GitHub Actions (手动或 cron)
        │
        ├─ 抓取 VPN Gate API（失败回退 GitHub 镜像）
        ├─ 解析 OpenVPN 配置 → 只保留 proto tcp → 得到 SSTP 候选
        ├─ 读回上一轮候选池 + 拉取社区 fork 的 data.json（只用于发现候选）
        ├─ 合并进候选池 → 按「近期可用 / 官方新节点 / 从没测过 / 可重试」排序
        ├─ canary 预检 3 个候选，识别检测端出口被拦（TCP Loop detected）
        ├─ 并发请求 Cloudflare Worker: /check?sstp=vpn:vpn@host:port
        │     主机名优先，失败再换 IP 重试一次
        ├─ 多信号判定住宅 / 机房 / 未知，按稳定性与延迟排序
        ├─ 过滤 Cloudflare 入口池（`edge_hosts.txt` 固定清单，或静态池 + 优选 API）
        └─ 生成 public/{data.json,pool.json,index.html,nodes*.txt}
                    │
                    └─ GitHub Pages → nodes.txt 作为 edgetunnel 的「自定义优选 IP」
```

## 快速开始

1. **Fork** 本仓库。
2. 打开 `Settings → Secrets and variables → Actions`，新增 Secret：
   - Name：`DOMAIN`
   - Secret：你的检测 Worker 主机名，**只填 host**，例如 `abc.workers.dev` 或 `check.example.com`
   - 不需要写 `https://`、不需要写 `/check`，工作流会自动拼成 `https://<DOMAIN>/check?sstp=vpn:vpn@`
3. 打开 `Settings → Pages`，把 **Source** 选成 **GitHub Actions**（工作流通常也会自动开启，失败时按此手动配置）。
4. 打开 `Actions → VPN Gate Node Check → Run workflow`，跑完即可访问：
   - 订阅：`https://<你的用户名>.github.io/<仓库名>/nodes.txt`
   - 仪表盘：`https://<你的用户名>.github.io/<仓库名>/`
5. 把订阅地址填入 edgetunnel 后台的「自定义优选 IP / 订阅」中。

## 自动更新

模板默认 **每 2 小时** 运行一次（`18 */2 * * *`）。想改成别的频率，编辑 `.github/workflows/check.yml` 里的 cron：

```yaml
on:
  schedule:
    - cron: '18 */2 * * *'
```

注意事项：

- GitHub 的定时任务最小间隔约 5 分钟，但实际通常会延迟几分钟，不保证准点；把间隔压到 5 分钟并不会真的 5 分钟跑一次。
- 仓库连续 60 天没有提交，定时任务会被 GitHub 自动停用。
- 需要固定时间就写 UTC 时间，例如北京时间 08:00 = `0 0 * * *`。

## 配置项

全部通过环境变量传入，工作流里已经处理好常用的几个。

### 检测与发布

| 变量 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `CHECK_WORKER` | 无（必需） | 检测地址前缀，必须以 `sstp=vpn:vpn@` 结尾。工作流由 Secret `DOMAIN` 拼出 |
| `CHECK_WORKERS` | 无 | 多个检测地址，逗号分隔（完整前缀或 host 均可）。按节点主机名哈希分配，单端点异常时自动复检 |
| `DOMAIN` | 无 | 仅工作流使用；Secret 形式，值为 Worker 的 host |
| `CHECK_CONCURRENCY` | `24` | 并发检测数，建议 16–24；Cloudflare 免费套餐并发太高反而更容易超时 |
| `CHECK_TIMEOUT` | `25` | 单节点检测超时（秒） |
| `CHECK_DEADLINE` | `1500` | 整轮检测的总截止时间（秒），超时未完成的节点按失败处理 |
| `MAX_CANDIDATES` | `400` | 单轮最多检测多少条候选（候选池可能有上千条，没必要全测） |
| `MAX_CHECK_NODES` | `0` | 精确限制本轮数量；`0` 表示使用 `MAX_CANDIDATES` |
| `MIN_SUCCESS_RATIO` | `0.1` | 官方 API 节点成功率低于该比例时拒绝发布（0–1），`0` 关闭。只统计官方候选，避免社区候选把比例拉低 |
| `MIN_SUCCESS_COUNT` | `5` | 可用节点少于该数量时拒绝发布 |

### 候选池与社区源

| 变量 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `COMMUNITY_SOURCES` | 6 个内置 fork | 社区节点池地址（`data.json` 或 `nodes.txt`），逗号分隔；设为空字符串 `""` 关闭 |
| `COMMUNITY_MAX_AGE_HOURS` | `72` | 社区节点超过该时长未检测则忽略 |
| `HISTORY_TTL_HOURS` | `48` | 上一轮检测成功且在该时长内的节点，本轮优先复测 |
| `POOL_URL` | 自动推导 | 上一轮候选池地址，默认 `<pages>/pool.json`；设为 `none` 关闭 |
| `PREFER_IP` | `0` | `1` 时优先用 CSV 里的 IP 探测，失败再回退主机名。默认关：Worker 用 IP 做 SSTP 握手会因 SNI 不匹配而失败 |
| `SSTP_TRY_443` | `0` | IP 直连失败时再试 443 端口（SSTP 是否也在 443 监听仍未验证，默认关闭） |

### 分类与入口

| 变量 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `ENABLE_IP_INTEL` | `1` | 用 ip-api 批量补全 ASN / hosting 信号，作为分类第二票 |
| `MAX_RESIDENTIAL_PER_COUNTRY` | `30` | 每个国家/地区写入 `nodes.txt` 的住宅节点上限 |
| `MAX_DATACENTER_PER_COUNTRY` | `15` | 每个国家/地区写入 `nodes.txt` 的机房节点上限 |
| `MAX_UNKNOWN_PER_COUNTRY` | `5` | 每个国家/地区写入 `nodes.txt` 的未知节点上限 |
| `EDGE_HOSTS` / `HOSTS_ENTRY` | 内置池 | 自定义入口池，逗号分隔，可带端口，如 `a.com:443,b.com:8443`；非 Cloudflare 网段的会被剔除。设了就只用手填的入口，不再混入优选 API |
| `EDGE_HOSTS_FILE` | `edge_hosts.txt` | 本机实测固定的入口清单文件；存在时优先它，同样不混入优选 API |
| `OPTIMAL_API` | `https://cf.090227.xyz/ct?ips=6&port=443` | 优选 API；每行一个 `IP:端口` 或 IPv6，逗号分隔多个 |
| `EDGE_VERIFY` | `1` | 对入口做一次 TCP 连通性抽查，剔除连不上的 |
| `EDGE_PROBE` | `0` | 本机跑流水线时才开：用刚测活的节点当探针，逐入口实测落点与握手。**在 GitHub Actions 里开它没用**，原因见下 |
| `EDGE_PROBE_MARGIN_MS` | `700` | 实测握手比最优入口慢超过该值就剔除 |
| `EDGE_PROBE_MIN_HOLD` | `3` | 至少保留多少个入口，避免全部被剔光 |
| `CHECK_VIA` | 空 | 把检测请求钉到这些入口 IP 上（逗号分隔）。Worker 会在该入口所在机房执行、从那里拨 SSTP，测出来的耗时才代表走这条路的真实体验。见下 |
| `PUBLIC_DIR` | `./public` | 产物目录 |
| `VPNGATE_API` / `VPNGATE_MIRROR` | 官方 API / 内置镜像 | 数据源，一般不用改 |
| `NODES_URL` | 自动推导 | 仅用于日志与派生地址；默认按 `GITHUB_REPOSITORY` 推导 |

### 入口优选要在你自己的电脑上做

`nodes.txt` 每行开头的入口 IP，决定了你连到 Cloudflare 的**哪个机房**。同一个 Cloudflare IP，
从你家宽带连过去和从 GitHub 机房连过去会落到完全不同的机房——实测同一批 13 个入口：

| 入口 | 你家宽带落点 | 握手耗时 |
| :--- | :--- | ---: |
| `172.67.74.102:443` | 香港 HKG | 1.04 s |
| `104.18.31.133:443` | 香港 HKG | 1.03 s |
| `104.20.29.222:443` | 香港 HKG | 1.30 s |
| `172.66.0.172:443` | 洛杉矶 LAX | 3.52 s |
| `104.17.145.145:443` | 圣何塞 SJC | 3.93 s |

但 GitHub 的 runner 在弗吉尼亚，它测出来正好相反：会保留 LAX/SJC、剔掉 HKG。
所以 `EDGE_PROBE` 默认关闭，别在 Actions 里开。

### 检测在哪个机房跑，决定排序准不准

`check` 请求按域名连接时，Worker 会在**离调用者最近**的机房执行，并从那里拨 SSTP。
于是同一个节点，不同机位测出来的握手耗时能差一倍：

| 检测怎么发 | Worker 执行机房 | 上游握手 rt |
| :--- | :--- | ---: |
| 按域名直连 `jk.example.com` | 洛杉矶 LAX | 2516–2980 ms |
| `CHECK_VIA` 钉到香港入口 | 香港 HKG | **1128–1454 ms** |

`CHECK_VIA` 就是干这个的：把检测请求钉在你实际会用的入口 IP 上，Worker 就在那个机房跑，
测出来的才是你走这条路会遇到的速度。

```bash
CHECK_VIA=172.67.74.102,104.26.14.148 python vpngate.py
```

国内直连 `vpngate.net` 通常会超时，这时流水线会自动降级用仓库里已发布的 `pool.json` 当候选池，
照样能跑完；建议带上仓库信息，否则拿不到 `nodes.txt` 地址：

```bash
GITHUB_REPOSITORY=owner/repo \
CHECK_WORKER=abc.workers.dev \
CHECK_VIA=172.67.74.102,104.26.14.148,104.18.31.44 \
python vpngate.py
```

跑完 `public/nodes.txt` 就是按香港机位排好序的结果，提交后订阅立刻用上。

**注意**：机位取决于**调用者离哪个机房近**，不是入口 IP 自带的属性。所以这条只在本机跑有效；
GitHub Actions 在弗吉尼亚，钉了入口也还是弗吉尼亚执行，排序依旧不代表你的体验。

还有一条容易踩的坑：`/check` 只验证「Worker → 节点」这一段，**不代表代理通道能通**。实测同一时刻，
`104.21.47.110` 的检查端 11/11 全部成功，但走 `cfoo` 的 vless+xhttp 直接超时。所以检查端适合粗筛候选，
最终能不能用要看 Clash 自己的延迟测试——把超时放宽到 12 秒以上，再交给 `url-test` / `fallback` 组去挑。

## 换优选 IP：三个入口，挑顺手的用

节点质量不稳定，一般隔一段时间就要换一批。`edge_hosts.txt` 就是那个「填写的地方」：
每行一个 `IP:443`，`#` 开头是注释，写完提交即可，流水线会**只**用这份清单。

### 1. 直接在 Actions 里粘贴（最快，不用改文件）

`Actions` → `VPN Gate Node Check` → **Run workflow** → `edge_hosts` 一栏粘贴这批 IP
（逗号或换行都行，`IP` 不写端口默认 443）→ 运行。留空则用仓库里的 `edge_hosts.txt`。

适合「临时想试一批」：不会改订阅文件里的固定清单，下次定时任务又回到 `edge_hosts.txt`。

### 2. 本机复制 → 一条命令写文件（推荐日常）

本机优选工具（CloudflareSpeedTest 之类）测完，复制结果，然后：

```bash
python tools/probe_edges_local.py --clipboard --no-probe --write
git add edge_hosts.txt && git commit -m "chore: 换一批优选入口" && git push
```

`--no-probe` 表示「我已经选好了，只做格式校验 + Cloudflare 网段过滤」，不会再去测一遍。
读不了剪贴板时，也可以用 `--entries "IP1:443,IP2:443"` 直接给。

### 3. 让我帮你按实测挑（会慢一点，但能剔除走远机房的）

```bash
python tools/probe_edges_local.py --clipboard --write --keep 4
```

它会逐个入口实测落点和 RTT，先按机房分组，再在最好的机房里按 RTT 选，写到 `edge_hosts.txt`。
`--keep` 控制保留几个。注意握手耗时受上游节点负载影响，同一次测量里也可能差 1 秒，
所以是否「顺着」还是看机房分布那一行。

换网络环境（换宽带、换城市、换运营商）后重跑一遍即可。不加 `--write` 时只打印排名和一行
`EDGE_HOSTS=...`，可以直接贴进 Actions 的 `edge_hosts` 输入框。

## 产物说明

### `nodes.txt`

每行一个 edgetunnel 可识别的条目：

```
入口域名:端口#国家-住宅-01$sstp://vpn:vpn@节点域名:端口
```

- 备注中的 `#`、`$` 会被剔除，避免破坏行格式
- 住宅在前、机房次之、未知最后；每个国家/地区有数量上限（见上表）
- 同一链接不会重复出现

另外三份按层次拆开的文件，适合只想用某一类节点的场景：

| 文件 | 内容 |
| :--- | :--- |
| `nodes.all.txt` | 全部可用节点，不受每国上限限制 |
| `nodes.residential.txt` | 只含住宅节点 |
| `nodes.datacenter.txt` | 只含机房节点 |

### `data.json`（schema_version = 2）

保留 v1 的所有字段，dashboard 无需改动；新增 `signals` / `confidence` / 候选池统计。

下面只截取 1 个国家/1 个节点做示例，真实文件包含全部检测结果。

```json
{
  "schema_version": 2,
  "generated_at": "2026-01-01 00:00:00 UTC",
  "source": "vpngate.net/api/iphone",
  "worker_host": "abc.workers.dev",
  "duration_s": 68.2,
  "stats": {
    "raw_nodes": 95, "sstp_nodes": 87, "checked": 400,
    "success": 31, "failed": 369, "worker_errors": 0,
    "timed_out": 0, "countries": 12,
    "residential_est": 18, "datacenter_est": 13, "unknown_est": 0,
    "candidates": 400, "pool_size": 1180, "community_seen": 640, "history_used": 260,
    "sources": {"api": 87, "community": 640, "history": 260}
  },
  "countries": {
    "JP": {
      "code": "JP", "name": "Japan", "count": 1,
      "residential": 1, "datacenter": 0, "unknown": 0,
      "nodes": [
        {
          "host": "public-vpn-153.opengw.net", "port": 443,
          "ip": "219.100.37.153", "country": "Japan", "country_code": "JP",
          "ping": 45, "score": 123456, "source": "api",
          "protocol": "sstp", "link": "sstp://vpn:vpn@219.100.37.153:443",
          "status": "success", "success": true,
          "latency_ms": 120, "colo": "NRT",
          "residential": "residential", "confidence": 0.75,
          "signals": {"worker_is_hosting": false, "ipapi_hosting": false,
                      "asn": 4713, "votes": {"datacenter": 0, "residential": 2}},
          "exit": {"ip": "198.51.100.7", "country": "Japan", "country_code": "JP",
                   "city": "Tokyo", "asn": 4713, "org": "NTT EAST", "is_datacenter": false}
        }
      ]
    }
  }
}
```

### `pool.json`

上一轮 / 历史候选的持久化记录（`host`、`port`、`ip`、最近成功时间、连续失败次数等）。下一轮从 Pages 读回，用来把「今天没在官方 API 里、但上周可用」的节点重新测一遍。`POOL_URL=none` 可关闭。

## 本地运行

```bash
python -m venv .venv && . .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt

# 只检测前 5 个节点，结果写到 ./public
CHECK_WORKER="https://abc.workers.dev/check?sstp=vpn:vpn@" MAX_CHECK_NODES=5 python vpngate.py
```

未设置 `CHECK_WORKER` 时会直接报错并提示如何配置，不会跑出一份坏数据。

## 测试

```bash
pip install -r requirements-dev.txt
pytest        # 含离线端到端测试：本地假数据源 + 假 Worker + 假社区池
ruff check .
```

## 常见问题

**Q：运行失败，提示 `未配置检测地址`**
A：没加 Secret `DOMAIN`，或 Secret 名字写错（区分大小写）。

**Q：自动启用 Pages 失败（403）**
A：去 `Settings → Pages` 手动把 Source 选为 **GitHub Actions**，再重新运行工作流。

**Q：所有节点都检测失败**
A：先确认 Worker 地址能手动访问：浏览器打开
`https://<DOMAIN>/check?sstp=vpn:vpn@www.iplocate.io:443`
能返回 JSON 才说明 Worker 正常。若返回错误，检查 Worker 是否部署、路由是否过期。

**Q：Worker 返回 `TCP Loop detected`，结果全是 0**
A：这是 Worker 所在 Cloudflare colo 的出站被拒（连 `8.8.8.8:443` 也一样），跟节点无关。流水线开跑前会先用 3 个候选做 canary，如果全部命中这个错误会直接中止并打印 `colo=XXX`；换一个 Worker、或等下一次调度换到别的 colo 即可。

**Q：以前能出节点，改版后 0 个成功**
A：先看 `CLOUDFLARE WORKER` 那两行「失败原因 Top / colo 分布」。如果是 `TCP Loop detected` 属于出口问题；如果是握手超时，确认 `PREFER_IP` 没被设成 `1`——用 IP 探测时 Worker 的 TLS 的 SNI 是 IP，SSTP 服务端会拒绝，表现为每个节点约 2 秒后失败。

**Q：Worker 全部请求异常 / 节点全红**
A：流水线会**拒绝发布**并保留上一次结果，这是预期行为，避免你的订阅被清空。

**Q：成功数很少**
A：VPN Gate 免费节点本身不稳定，且 Cloudflare 免费套餐的 CPU 配额可能不足以完成 SSTP 握手。可先用 `MAX_CHECK_NODES=10` 抽样确认，再考虑换自建检测机或增加 `CHECK_WORKERS`。

**Q：`data.json` 里的住宅/机房准不准**
A：多信号投票结果，不是权威判定。`confidence` 越低越不可靠；`unknown` 表示既没有机房信号也没有住宅信号。

**Q：为什么订阅里的入口 IP 都差不多，换了 IP 会不会更快**
A：入口决定你连到哪个 Cloudflare 机房（香港 / 洛杉矶 / 圣何塞），握手能差 1 秒以上，但**落到哪个机房只取决于你自己的宽带出口**，GitHub 机房测不出来。换一批见上面的「换优选 IP」：Actions 里粘贴，或本机 `python tools/probe_edges_local.py --clipboard --no-probe --write` 写进 `edge_hosts.txt`，流水线就只用手填的入口，不会再混入优选 API 的 IP。

**Q：为什么订阅里有节点连不上**
A：`nodes.txt` 里的「入口」是 Cloudflare 边缘地址，只影响连 Worker 的那一跳；真正的 SSTP 上游是每行末尾的 `$sstp://` 部分。入口已按 Cloudflare 网段过滤，但节点本身随时会下线，所以订阅需要定时更新。

## 已知限制

- VPN Gate 官方 API 单轮只给约 95–96 个节点，TCP(SSTP) 约 80–90 个，且没有分页；要扩大覆盖只能靠历史候选池和社区 fork 的节点池（它们同样是这些节点的历史快照）。
- VPN Gate 没有 HTTPS 接口，只能走 `http://`，部分网络环境可能访问不了。
- 「`proto tcp` 即 SSTP」是基于 VPN Gate 行为推断的近似：官方 API 没有 SSTP 字段，TCP 端口即 SSTP 监听端口。
- 社区节点池只用于「发现候选」，全部会用你自己的 Worker 重新检测，不会直接采信别人的成功标记。
- 检测依赖第三方 Worker 与 IP 库，结果不代表节点长期稳定。

## 免责声明

本项目仅用于学习网络协议与自动化流水线，请遵守当地法律法规与 VPN Gate 的使用条款，不要用于任何违法用途。节点由第三方无偿提供，可用性与安全性不做任何保证。

## Star History

[![Star History Chart](https://api.star-history.com/svg?repos=hezhanleiok/gate&type=Date)](https://star-history.com/#hezhanleiok/gate&Date)
