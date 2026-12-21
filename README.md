# cc_Env

面向 Claude 使用环境的可复用 Codex Skill：从 Clash 国内／海外分流，到所有订阅的节点自动选择（当前节点能用就不动，失效才换；也列出全部节点供手选）、静态 ISP 链式出口和最终加固。

## 使用

Skill 位于 [`skills/clash-static-isp`](skills/clash-static-isp/SKILL.md)。复制整个文件夹到 `~/.codex/skills/clash-static-isp`，重新载入技能后调用：

```text
使用 $clash-static-isp，为我的 Clash 全部现有订阅完成分流、静态 ISP 链式代理、检查和恢复准备。
```

开始时 Skill 会先询问是否运行关联的 [claude-cleanup](https://github.com/suyuan2022/suyuan-skill/blob/main/claude-cleanup/SKILL.md)，审计并选择 Claude 本机状态清理／本地 ID 重置。可以跳过；选择执行仍需完成外部 Skill 的具体操作确认。此关联不是完整设备／浏览器指纹清除承诺，外部脚本不包含在 cc_Env ZIP 中。调用与依赖说明见 [claude-cleanup.md](skills/clash-static-isp/references/claude-cleanup.md)。

完成可选前置选择后，提供**你自己的**静态 ISP 代理协议、主机/IP、端口和账号信息；密码使用本机隐藏输入或受支持的安全表单。仓库不提供代理服务，不包含真实账号或订阅。

## 覆盖流程

1. 发现实际客户端、生效配置和全部现有订阅，完整备份。
2. 严格筛选国内域名＋国内 IP 直连，保留 LAN；未知域名走海外。
3. 保留原始节点，配置断线不回落直连的海外组：分流阶段手动选节点；接入静态出口后自动选节点，当前节点失效时在同一订阅内换一个。
4. 全订阅接入“原节点 → 静态 ISP”的末端链，逐节点记录连通性。
5. TUN 接管命令行、海外 DNS 经末端、验证两段断线及恢复。
6. BrowserLeaks DNS 检查、关闭 Mac 系统代理、清理终端和 Claude 中转残留。
7. 保存本地验收报告和有哈希保护的恢复入口。

完整历史步骤映射见 [process-history.md](skills/clash-static-isp/references/process-history.md)，执行命令见 [runbook.md](skills/clash-static-isp/references/runbook.md)。

已纳入后续重连故障修复：[节点入口 DNS 诊断](skills/clash-static-isp/references/node-dns.md)。用 DNS 始终开启的受控实验区分节点专用解析问题；仅对证实有问题的精确主机覆写，不改变海外 DNS、静态出口或其他订阅。提供 `node_dns.py compare` 隔离诊断脚本和精确覆写优先级回归测试。

自动文件适配器针对 **macOS + Clash Verge Rev 2.5.5**；使用 Mihomo 1.19.31 验证。其他客户端／版本需要先核对扩展顺序。生成脚本、隔离核心、真实 TUN 测试是不同层的验证；不能以离线通过冒充全部节点已连通。

接入静态出口后，首跳节点默认自动选择：当前节点能用就一直用，失效才在该订阅的原节点之间换，恢复后也不会跳回去，不回落直连。可见组第一项是自动，后面列出全部可用节点供应急手选；手选的节点失效后交还给自动。出口 IP 固定，所以换首跳不影响网站看到的地址；分流阶段没有固定出口，仍由用户手动选节点。流量／到期提示等占位节点不列出；高倍率节点只能手选，不进自动候选；plan 中设 `"upstream_failover": false` 可恢复纯手动。探测默认测到美国西部的单一地区主机，出口在别处时应换成当地主机（见 [runbook.md](skills/clash-static-isp/references/runbook.md)）。逐节点测试和节点 DNS 诊断会在隔离副本中临时固定所测节点，避免自动切换掩盖失效节点。该功能已在 Mihomo 1.19.33 隔离核心上实测换节点、恢复后不跳回和全部失效时拒绝。

另有两个可选项：`auto_lists` 增加每天自动更新的国内／海外名单，减少国内网站绕道；`upstream_only_rules` 让被静态 ISP 屏蔽的站点（如部分服务商屏蔽 PubMed 等政府网站）和免登录的大文件下载只走机场节点。两者都不直连海外网站，Claude／Anthropic 官方域名始终先匹配并走静态出口。

已有错误的分诊与可选低频网络测时见 [verification.md](skills/clash-static-isp/references/verification.md)。本流程不添加 Claude 登录、token 刷新或推理／会话测试。固定出口用于保持路径一致，不保证响应速度、账号状态或服务可用性。

Python 3.11+ / PyYAML、Node.js 18+。规则数据运行时从原作者仓库下载，以 Git commit 和 SHA256 锁定，不随技能分发。新增订阅或名单更新后重新运行对应阶段。

凭据、生成配置、订阅原文、备份和报告保存在 Git 仓库外的私有目录。此仓库只放通用实现和虚构测试数据。运行时“断线不回落”不等于关闭 Clash/TUN 后的系统防火墙断网开关。

## 验证开发包

```bash
python3 -m pip install -r skills/clash-static-isp/scripts/requirements.txt
python3 -m unittest discover -s tests -v
python3 -m unittest discover -s skills/clash-static-isp/tests -v
node --test skills/clash-static-isp/tests/overlay.test.cjs
```

可选：设置 `MIHOMO_TEST_BINARY` 为本机已安装的 Mihomo 路径，启用不访问外网、无真实凭据的临时核心集成测试。
