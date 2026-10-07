# 节点入口 DNS 故障与应用反复重连

用于配置阶段审核节点专用 DNS，或配置后出现 `reconnecting`、`wait for network`、TLS 建立前断开／新连接超时。不要把本次某个供应商 DNS 的失败推广为“所有供应商 DNS 都不能用”，也不要给所有用户强制套一个解析器。

## 先定位失败发生在哪一层

“规则模式”“系统代理开关”“TUN”分别检查。系统代理关闭但 TUN 正常时，应用仍可经 TUN 进入静态链。对比**同一目标、相近时间**的无环境代理 TUN 请求和显式本机 HTTP 代理请求；两条路径都失败时，单纯重开系统代理并没有排除两者共用的首跳问题。

读取核心 `/connections` 和相关日志，记录目标域名、入口类型、规则、代理链和错误阶段。进程字段为空时，只能证明服务域名的流量经过该路径，不能声称已按 PID 归因。现存长连接仍有传输也不代表新连接健康。

应用日志只提取时间、错误类别及无 token 的 host/path；排除聊天正文、模型推理与工具输出，避免把我们自己的诊断文字当成新错误。`ECONNRESET` 或 TLS 前断开只能说明现象；需要核心中“末端连接错误 → 首跳主机 → 具体地址拨号超时”才能进一步缩小范围。

不同 DNS 回答不同 IP 本身并不证明污染；CDN、地域和负载均衡都可能如此。结合**实际节点入口域名、A/AAAA 回答、拨号地址、连接结果**判定，不按 IP 所在国家或云厂商品牌直接下结论。Mihomo 普通 `/dns/query` 的回答也不能不加验证就当作节点专用解析器的回答。

检查配置前提：`proxy-server-nameserver-policy` 仅在 `proxy-server-nameserver` 非空时生效；`respect-rules` 也需要独立节点解析，避免解析代理所依赖的循环。官方不建议将 `respect-rules` 与 `prefer-h3` 叠加，不能把启用 HTTP/3 当作通用提速修复。依据 [Mihomo DNS 文档](https://wiki.metacubex.one/en/config/dns/)。已有 HTTP/API 错误时先按 [Claude 错误分诊](verification.md) 检查认证、权限、额度或服务过载，不能一律归因于 DNS 或换 IP。

## DNS 必须一直开启的对比

本次故障的关键教训：把隔离核心的 `dns.enable` 设为 `false` 会改变实际解析路径，不能拿其成功结果证明原 `proxy-server-nameserver-policy` 正常。Mihomo v1.19.31 的 `updateDNS` 在此分支清空普通、节点及 DIRECT 解析器。见 [对应源码](https://github.com/MetaCubeX/mihomo/blob/v1.19.31/hub/executor/executor.go#L225-L233)。

复现时使用同一版本核心、同一节点及定义、同一静态末端／账号、同一物理接口、同一组公开测试 URL，保持 `dns.enable: true`、全局 `ipv6` 和 `dns.ipv6` 不变。仅隔离所需的 TUN、监听端口、控制接口和缓存目录发生一致的变化；**唯一实验差异**应是目标节点主机的精确 `proxy-server-nameserver-policy` 条目。普通网站的 `nameserver` 和 `nameserver-policy` 都保留。

准备一份本地 `replacement-resolvers.json`，数组中写入这次有依据选择的候选 DoH/DoT；不在聊天、命令行或报告回显私有 DNS token。helper 接受没有片段或仅有 `#DIRECT` 的地址，统一补成 `#DIRECT`，不会接受其他代理组或跳过 TLS 校验的参数。下面仅为常见候选示例，不是对任何机场都适用的默认修复：

```json
["https://223.5.5.5/dns-query", "https://doh.pub/dns-query"]
```

使用新私有报告文件，显式提供实际节点和已经确认的出口：

```bash
python3 "$SKILL_DIR/scripts/node_dns.py" compare \
  --config "$RUN_DIR/effective.yaml" --core "$MIHOMO" \
  --node "$EXACT_NODE_NAME" --interface "$PHYSICAL_INTERFACE" \
  --asset-base "$CORE_HOME" \
  --replacement-resolvers "$RUN_DIR/replacement-resolvers.json" \
  --expected-exit-ip "$EXPECTED_EXIT_IP" \
  --report "$RUN_DIR/node-dns-comparison.json"
```

该 helper 面向已经生成静态链的有效配置。只有分流、还没有静态末端时，先按同样变量控制原则检查节点解析／拨号，或在私有目录生成本来就要验证的链式配置；不要伪造组名或账号来通过预检。旧配置的组名不同可显式传 `--upstream-group`、`--exit-group`、`--static-proxy`，不能为了匹配默认名称改用户节点。需要能确定待测节点的完整定义及 server；provider-only 无法安全物化时报告缺口，不猜 IP 或改名字。

脚本只操作自己创建的无 TUN 核心，顺序运行 **原策略 → 精确替代策略 → 原策略复测**，各自使用新缓存。它不改当前客户端，也不会自动部署或切换活动节点。若原策略没有稳定复现、替代未通过、配置加载失败、认证／站点 HTTP 错误、缺少首跳失败证据，应保留 `inconclusive`／`not-reproduced`，不要把偶然自行恢复归因于修复。诊断结论与原有 `passed / failed / unavailable / not-tested` 网络检查状态分开记录。

原有效策略若含逗号合并的主机键，三组实验先共同将目标主机从该键拆出，其他主机策略保留，避免替代项与旧分组发生核心展开冲突；若同一主机有互相冲突的原值，先停止并核实真实生效配置。错误关联还必须匹配完整节点主机和拨号／解析错误上下文，不能把 `exit.entry.example.invalid` 的故障误认为 `entry.example.invalid` 的故障。

遇到多个供应商解析器可逐一测试，避免其中快速返回的不可用回答掩盖其他解析器的正常回答。默认只做一轮受控三组实验；只有出现矛盾证据才扩大检查，不无限重试或压测服务。

## 最小持久修复

确认替代方案有效后，先备份对应订阅脚本和客户端配置，校验哈希。将该订阅 plan 的 `approved_node_dns_policy` 中**实际目标主机的精确键**设为验证过的解析器；保留其他已审核节点策略。示意中的 `entry.example.invalid` 必须换成发现的真实节点 server：

```json
{
  "approved_node_dns_policy": {
    "entry.example.invalid": [
      "https://223.5.5.5/dns-query",
      "https://doh.pub/dns-query"
    ]
  }
}
```

不要用这个片段整体替换一个还包含其他必需条目的已有 policy。渲染器会为节点 DNS 指定 `#DIRECT`，并确保精确单键优先于旧的逗号分组键，不依赖 JSON 属性顺序。通配父域与其他节点条目仍保留；普通海外域名解析继续绑定静态末端。此修复不改 DNS 总开关、分流规则、首跳节点定义、静态凭据或系统代理开关。

按受支持客户端流程重新 stage→验证→备份→应用，或对既有已验证脚本执行同等的精确补丁；对比完整生成结果，除了目标节点 DNS 条目不应有其他变更。重新激活当前订阅并检查真正生成的配置；只改临时 `clash-verge.yaml` 不算持久修复。订阅更新和后续重生成也必须保留该经过验证的精确覆写。

需要排除缓存时使用该版本官方支持的 DNS 缓存刷新；别顺带清掉 fake-IP 映射或重启全部应用。**刷新前已经恢复，或刷新后很快又失败，都不能声称“清缓存修好了”。** 缓存刷新本身不是持久 DNS 修复。

## 修复后验收

- 重复与修复前相同的 TUN／显式代理请求，区分 TLS 建连、HTTP响应、认证服务功能三层结果。未认证后台根路径返回403只证明有HTTP响应，不能当成功登录或可用会话。
- 国内站点仍有 DIRECT 路由证据；海外 trace 仍是独立确认的静态出口；DNS开启、TUN开启、规则模式和海外末端不变。
- 被动观察应用新日志，排除自身诊断文字，报告观察窗口和新增重连数量；几十秒无错误不是永久稳定保证。
- 修复只覆盖实测的节点主机／订阅，不把这份证据推广到其他节点和所有订阅。原有代理断线拒绝规则仍保留。

本次经验是：供应商专用 DNS 可以返回合法但对节点端口不可用的地址，使 TUN 和本机 HTTP 代理同时失败；更换这个节点的解析路径即可恢复同一静态出口。**不要因此给 Codex 特设直连、打开全局、关 DNS，或去掉静态链。**

参考：[Mihomo 节点专用 DNS 配置](https://wiki.metacubex.one/config/dns/#proxy-server-nameserver-policy)、[缓存 API](https://wiki.metacubex.one/api/#cachednsflush)。
