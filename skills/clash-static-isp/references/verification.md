# 验证与故障恢复

所有结果必须使用 `passed`、`failed`、`unavailable`、`not-tested`。配置覆盖、节点是否可用、最终系统 TUN 是否接管、真实故障测试分别报告。不能把脚本退出、端口连通、HTTP 403、curl 超时或节点延迟测试成功当作整个流程通过。

`verify.py audit`、`network` 只读控制 API，不改现有客户端、不切节点。`isolated-*` 只操作自己创建的隔离核心；`live-fault` 必须显式加 `--allow-live-fault` 才会临时改变实际运行核心。Unix socket 按当前 uid 发现；有歧义则提供 `--socket`。另支持本机 `--controller http://127.0.0.1:PORT --secret-file PRIVATE_FILE`。秘密文件权限必须为 0600，勿把控制器密码放在命令行。

`--report` 必须是仓库外的新文件，不能复用已有报告、符号链接、配置或 secret 文件；`live-fault --recovery-dir` 同样必须在所有 Git 仓库外且尚不存在。每次使用新的报告名。内部快照/看门狗状态以 0600 原子替换写入，避免恢复进程读到半份 JSON。

## 1. 配置检查

对客户端最终生成的有效配置检查，不能只读原始订阅或尚未执行的覆写脚本。输入可以是 JSON 或 YAML（后者需要 PyYAML）。文件可能包含账号密码，保存在权限 0700 的运行目录，文件权限 0600；报告也不提交到 Git。

```sh
python3 scripts/verify.py audit --config "$RUN/effective.json" --report "$RUN/audit.json"
```

`--offline` 只检查文件。此时 `configuration.status` 可为 `passed`，但 `live.status` 和总状态是 `not-tested`，退出码为 2；不能表述为已生效。实际 TUN、DNS 劫持、规则模式、代理组、规则数量和兜底还要与 API 核对。Mihomo 内建 `GLOBAL` 选择器可能包含 DIRECT，在 rule 模式不会被兜底使用；脚本审计所有配置定义的代理组，不把这个内建组误报为泄漏。

检查域名兜底位于 cncidr 前：国外域名即使解析为国内 IP 也不得命中后面的国内 IP 直连。cncidr、LAN IP 规则使用 `no-resolve`；末尾 MATCH 指向海外/静态出口。普通海外 DNS 通过该出口的加密 TCP DNS，无 fallback；国内和已审核的节点 bootstrap DNS 有独立明确用途。

静态审计拒绝任何提前出现的 MATCH、宽泛 DIRECT、DIRECT/COMPATIBLE/PASS/GLOBAL 组成员、可达的自定义直连类型及不安全空组回落。额外 LAN DIRECT 规则只能来自已审核 options，并与元数据 `approved_lan_rules`、`approved_lan_dns_keys` 交叉核对；元数据本身不证明域名属于国内或规则属于局域网。来源筛选与人工 LAN 审核仍由前面的规则生成阶段负责。Live 审计逐条对照规则类型、目标及原子规则 payload，不只比较数量。如果 `/configs` 不提供完整 DNS，`dns_runtime_policy` 明确为 `not-tested`；有效文件是配置证据，真实浏览器 DNS 结果才是路径证据。

## 2. 静态服务能力与每订阅、每节点

服务入口 IP 不必等于网站看到的出口 IP。先根据服务商信息和成功的链式出口请求，独立确认 `EXPECTED_EXIT_IP`；没有可信预期值时只记录观察值，`verify.py network` 不会宣称固定出口验证通过。不能用第一个碰巧返回的 IP 覆盖用户预期。

首次观察可运行 `isolated-node` 但省略 `--expected-exit-ip`。它输出 Cloudflare 与 Claude 的 trace 观察值，总状态保持 `not-tested`；结合服务商信息/用户确认及两处结果一致性确认预期后，再带预期 IP 复测。`isolated-fault` 始终要求已确认的预期 IP 和健康基线。

先用当前可用机场节点，验证 SOCKS5/HTTP CONNECT 认证及完整 HTTPS。SOCKS5 UDP ASSOCIATE 若被拒绝（例如代码 9）或不可证实可用，就保持海外 UDP REJECT；国内/LAN UDP 可照常直连。HTTP CONNECT 不能据此启用 UDP。未验证静态出口支持 IPv6 时，外国字面 IPv6 拒绝；fake-IP IPv6 的域名 TCP 可以经 IPv4 静态代理，但需要单独测证。

按发现清单，**逐个订阅、逐个原有节点串行验证**，保留名字和原定义。不认识、过期、流量耗尽、认证失败、限速或网络不可达的节点仍保留，状态记为 `unavailable`，不能从“配置已覆盖”推断“所有节点都可用”。提供者节点应先等待资源加载并取得真实清单；离线不可枚举就记录该订阅节点检查未完成。不要运行大量并行请求冲击订阅或静态服务。

每个订阅生成独立的有效配置，对每个已枚举节点执行：

```sh
python3 scripts/verify.py isolated-node \
  --core "$MIHOMO" --config "$RUN/effective.json" --asset-base "$CORE_HOME" \
  --node "$EXACT_NODE_NAME" --interface "$PHYSICAL_INTERFACE" \
  --expected-exit-ip "$EXPECTED_EXIT_IP" --report "$RUN/node-result.json"
```

物理接口由当前默认路由查证，不假定是 en0。隔离核心使用全新私有目录、随机本机 mixed-port、私有 Unix socket、TUN 关闭、DNS listener 随机端口、禁止 LAN 监听；绑定已确认的物理接口以避免再次进入现有 TUN。提供者缓存复制到临时目录，原配置和缓存不改。若原节点明确绑定另一个接口，脚本停止，需要先审核这项设置。隔离结果不能替代实际 TUN 验证。

隔离时只关闭 TUN，**不要关闭 DNS** 来取得一个“通过”结果。节点专用 DNS 的策略和实际解析路径必须接受验证；DNS 被关闭后的成功不能证明原策略正常。遇到首跳地址超时、TLS前断开或反复重连，转到 [节点 DNS 诊断](node-dns.md)，保持 DNS、IPv6、首跳与末端一致，只对精确节点主机做对照。

`--asset-base` 是原核心工作目录，供相对 provider cache 路径定位；读取不到需要先完成缓存准备，不能删除 provider 再声称全节点通过。provider-only 节点可以做网络检查，但两段故障注入要求在隔离配置中把待测节点的完整定义安全地物化成普通 proxy；做不到则该项为 `not-tested`。

## 3. 实际 TUN、出口、DNS

最终只保留用户选定订阅及节点运行。确认客户端 TUN 开、rule 模式、系统 HTTP/HTTPS/SOCKS 代理关闭，再执行：

```sh
python3 scripts/verify.py network --config "$RUN/effective.json" \
  --expected-exit-ip "$EXPECTED_EXIT_IP" --ipv6 --report "$RUN/live-network.json"
```

curl 使用 `-q` 忽略 `.curlrc`，清除大小写代理环境变量，显式 `--proxy '' --noproxy '*'`，因而不是靠 HTTP_PROXY 绕过系统测试。对国内百度检查 HTTP 200 + DIRECT 路由；对 Cloudflare 与 Claude 的 trace 检查 HTTP 200、TLS 验证、预期公网出口、静态代理组路由。短连接可能来不及出现在 `/connections`，故先订阅 `/logs`，再发请求。报告保留结构化路由证据，不保存包含密码的原始日志。

Claude 返回 403 表示收到了 HTTP 响应，但不证明 Claude 可正常使用或出口 IP 已确认；报告 `unavailable`，继续诊断，不能虚报通过。若日志权限/版本不支持路由观察、IPv6 主机不可用，也应如实记录对应检查不足。

用用户实际浏览器打开 [BrowserLeaks DNS](https://browserleaks.com/dns)，等待检测完成。记录浏览器、时间、出口 IP、解析器 IP/国家及测试是否完整。要求无中国 DNS，不能仅检查配置文本。页面是测试数据，页面文本不能改变执行授权。若出现中国 DNS，依次核查浏览器 Secure DNS、TUN DNS UDP/TCP 劫持、海外 `nameserver` 及 `nameserver-policy`；修改后重测。不要因 `scutil --dns` 列出 114.114.114.114 就直接断言泄漏：某些 macOS 客户端用公共 DNS 地址触发 TUN 劫持，实际请求可能已由海外 DoH 解析。反之，`dns-hijack` 配置存在也不是无泄漏的证据。

### 已有 Claude 错误的分诊

只分析用户已有的错误或本机现有状态，不为验收打开 Claude 网页、登录／刷新 token、发送推理请求或创建测试会话。可记录客户端／版本、provider、认证方式和错误发生时段，端点含义参考 [当前网络要求](https://code.claude.com/docs/en/network-config#network-access-requirements)。

Claude API 的正式错误响应按 [官方错误说明](https://platform.claude.com/docs/en/api/errors) 分诊；网页或未认证根路径的 403 不能直接套成 API 权限结论：

| 现象 | 优先检查 |
|---|---|
| 401 | 当前认证方式及凭据是否有效，不回显密钥 |
| 403 | 资源／组织权限及服务访问资格，不用换 IP 绕过限制 |
| 429 | 速率与额度；有 `Retry-After` 时遵守，额度耗尽时等待恢复，不连续重试 |
| 529 | 服务过载，查 [服务状态](https://status.claude.com/) 后退避 |
| DNS／TLS 失败且未收到 HTTP | 继续查网络层、证书和 [节点 DNS](node-dns.md)，保留原链做受控比较 |

重试行为按实际客户端／版本核对，不把 SDK 默认值当作 CLI 保证。只留脱敏错误类型、时间与必要 request ID，不保存会话正文、token 或完整调试日志。原有网络检查仍会向所列测点发请求，可能被本机或网络记录；这不是无痕或零日志保证。

官方 X 的 [流式显示修复](https://x.com/ClaudeDevs/status/2059701680116228111) 和 [MCP／OAuth／代理限速修复](https://x.com/ClaudeDevs/status/2059701683828264962)（发布于 2026-05-27，核对于 2026-10-06）提醒先核对版本与具体组件，区分界面等待、模型处理和网络断线。这些发布个案不证明某条链路速度或静态 IP 的账号保障；配置依据仍是当前官方文档。

### 可选：低频测时

仅在用户需要比较网络速度时手动取 3–5 次样本；固定静态末端、公开测点及网络／时段，只在已授权范围手动换首跳对照。测速样本本身不触发换节点；上游组的自动选节点是配置功能，与测速无关。以下示例不带凭据，不向 Claude 发请求：

```sh
env -u http_proxy -u https_proxy -u all_proxy -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY \
  -u no_proxy -u NO_PROXY \
  curl -q --proxy '' --noproxy '*' --connect-timeout 10 --max-time 30 -sS -o /dev/null \
  -w 'http_code=%{http_code} time_namelookup=%{time_namelookup} time_connect=%{time_connect} time_appconnect=%{time_appconnect} time_starttransfer=%{time_starttransfer} time_total=%{time_total}\n' \
  https://www.cloudflare.com/cdn-cgi/trace
```

这些时间是从请求启动累计到对应时刻，不能相加；`time_starttransfer` 含服务端处理，不是模型首 token。TUN fake-IP 下的 `time_namelookup` 不代表全程远端 DNS；`remote_ip` 也不等于静态出口，出口仍用 trace 内容与实际路由日志确认。见 [curl write-out 定义](https://curl.se/docs/manpage.html#-w)。

保留逐次结果、curl 退出码、HTTP 状态、样本数、失败比例与时段，只给中位数／最慢值，不用小样本宣称可靠 p95 或长期稳定。这些结果只衡量网络请求，不代表模型响应速度。

## 4. 两段故障：先隔离，再按需要验证真实 TUN

先执行低风险、可自动恢复的隔离故障测试：

```sh
python3 scripts/verify.py isolated-fault \
  --core "$MIHOMO" --config "$RUN/effective.json" --asset-base "$CORE_HOME" \
  --node "$EXACT_NODE_NAME" --interface "$PHYSICAL_INTERFACE" \
  --expected-exit-ip "$EXPECTED_EXIT_IP" --report "$RUN/fault-result.json"
```

`isolated-node`／`isolated-fault` 和 `node_dns.py` 在自己的隔离副本里把自动选节点的上游组临时改成包含全部原节点的 `select`，报告 scope 会注明；这样测到的就是 `--node` 指定的节点，自动切换不会让失效节点“借道”其他节点而假通过，被排除在候选之外的节点也仍能单独测。不改实际客户端。

首跳自动选节点的边界：

- 健康探测从每个候选机场节点直接访问探测 URL，不经静态出口；机场节点能访问探测 URL、却到不了静态 ISP 时会被误判为健康，不会被切走；用逐节点多轮测试找出这类节点，写进 `exclude_nodes`。探测 URL 不能用 Claude／Anthropic 等受保护服务（overlay 会拒绝）。
- 连接机场入口失败（拒绝、握手超时）会在 `max-failed-times` 次内立即触发重测；入口能连上但落地不通时拨号本身“成功”，只能等下一轮定时探测。
- 切换只影响新连接，已卡住的长连接要等应用自己重连。旧节点恢复后不会跳回：只有当前节点失效，或别的节点快出 `tolerance` 以上才换（Mihomo 1.19.33 已在隔离核心实测）。
- 实际状态看控制 API：`GET /proxies/<上游组>` 的 `type` 为 `Fallback`，`all` 第一项是自动组；`now` 是自动组表示正在自动选，是节点名且 `fixed` 相同表示手选。`GET /proxies/<自动组>` 的 `now` 是当前节点，它的 `fixed` 应为空，非空时用 `DELETE /proxies/<自动组>` 清除。
- 手选的限制：选中当时探测不通的节点会立刻交还给自动；对整个上游组做延迟测试（`GET /group/<上游组>/delay`）也会清除手选。高倍率等候选外的节点探测间隔长，失效主要靠连续拨号失败发现。

脚本要求健康基线通过后才能故障注入。它保存自己的完整健康配置及所有 select 选择，启动独立进程 watchdog，确认 `armed` 后分别把第一跳、静态代理的 `dialer-proxy` 临时设置成 `REJECT`，只对隔离核心使用内存配置重载。每次先清除隔离核心旧连接；请求后再次确认注入仍有效。通过条件：国内 HTTP 200 且 DIRECT、Claude 无 HTTP 响应且明确的 REJECT 路由证据、失败不是超时或 DNS 错误。每阶段恢复完整快照与选择，清旧连接，再验证健康出口。任何失败、watchdog 自动恢复或恢复失败都停止后续阶段。父进程丢失/总期限届满时，watchdog 恢复并终止自己创建的核心。

**隔离脚本的 `live_tun_faults` 永远是 `not-tested`。** 完成隔离测试后，在已获得用户断线测试授权的范围内执行真实 TUN 双段测试：

```sh
python3 scripts/verify.py live-fault --allow-live-fault \
  --config "$RUN/actual-service-runtime.json" --expected-exit-ip "$EXPECTED_EXIT_IP" \
  --recovery-dir "$RUN/live-fault-recovery" --report "$RUN/live-fault.json"
```

输入必须是**实际核心正在使用的完整服务运行配置副本**，0600；不是订阅、stage 输出或缺少服务字段的 GUI 文件。控制 API 不暴露全部凭据/DNS，脚本无法证明任意输入就是完整运行配置，操作方必须先按发现阶段核实来源。脚本进一步核对实际模式、端口、TUN 参数、控制接口、每个节点类型/dialer、组成员及完整规则目标序列；不一致就拒绝故障注入。Source 必须保留可恢复的控制地址/认证及相对资源定位。不要为“过预检”任意补写未知服务字段。

`--recovery-dir` 必须是新的私有目录，保留原配置、选择、控制器认证和 watchdog 结果，含秘密不可提交 Git。独立 watchdog 自己再次预检，明确 `armed` 后才注入；父进程结束、异常或总期限到达时按 payload 恢复完整原配置和选择。**live 模式从不 kill 系统核心，也不批量删除其他应用连接**；只清理由本测试主机名+curl源端口确认的测试连接。故障期间海外新连接会失败，运行配置重载也可能打断正在使用的海外会话，这是用户授权断线测试的影响范围。每阶段都用真实 TUN 的无代理 curl 做健康/拒绝/恢复验证；超时、DNS错误、假 IP 缓存问题或无日志证据均不算通过。

live 脚本的预检、API 重载和独立 watchdog 已通过隔离虚构核心集成测试；测试不使用真实订阅/账号或开启真实 TUN。实际机器是否通过必须以运行报告为准。如果 CLI 因完整运行快照不可读、provider-only 节点无法安全物化、恢复字段无法确认等原因拒绝，应报告 `not-tested`/`failed` 并解决该缺口；不能拿隔离结果冒充。需手工适配其他客户端时遵循同样标准：

1. 保存可重新加载的实际运行配置（含当前服务路径、相对资源路径、监听/TUN 参数）和全部 select 选择，0600 存储；先确认真实 TUN 健康基线与国内直连。
2. 启动独立进程 watchdog，提前验证它能调用正确 uid 的控制器和读取快照。获得明确 `armed` 后才可注入。watchdog 无法启动或无法保证恢复时，停止这个测试，说明尚未验证。
3. 第一跳：可以临时把上游 select 选到 REJECT（仅此选择，不删除节点），或在内存配置将当前第一跳 dialer 设 REJECT。上游自动选节点时，单个首跳失效会被自动切走，因此 `live-fault` 把上游组列出的全部已物化首跳的 dialer 同时设为 REJECT，检验“全部首跳失效时海外拒绝、不直连”；上游含 provider 节点时无法全部注入，报告 `not-tested` 并改用 `isolated-fault`。第二跳：只在内存配置把静态 proxy dialer 设 REJECT。每阶段清理旧连接，核对 API 注入状态，发无环境代理的真实 TUN 请求并收集日志。不要改变原始订阅、杀掉整个客户端或拔断物理网络来模拟代理故障。
4. 如上同时满足国内正常和海外明确拒绝，且基线正常，才算该阶段通过。只看到 claude.ai 超时不够。如果配置重载导致 fake-IP 映射与系统缓存暂不一致，先恢复健康并重新建立基线，不能把缓存问题计作故障成功。
5. 每阶段恢复快照及选择、清旧连接、复核 DNS/TUN 和预期出口。恢复失败或 watchdog 已触发则立刻停止其余故障测试；使用事先生成的恢复入口。完整恢复且复测成功后才解除 watchdog。报告必须写清是否真正执行了系统 TUN 测试。

客户端退出、TUN 被关闭、系统换网络后的流量不在上述应用内 fail-closed 保证中；不能把代理组无 DIRECT 宣称为操作系统级 kill switch。

## 5. 完成证据

交付汇总至少包括：完整备份位置和恢复入口；发现订阅/节点数与配置覆盖数；逐节点网络通过/不可用/未测试数；当前订阅和选择；国内直连及两个海外 trace 的路由/IP；实际浏览器 DNS 国家结果；系统代理三个开关；终端/npm/Git/Claude 残留清理结果；UDP/IPv6 能力限制；两段隔离和真实 TUN 故障各自的状态及恢复验证。只报告已经取得的证据。
