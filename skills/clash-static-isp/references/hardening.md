# DNS、系统代理与终端残留

## 浏览器 DNS 泄漏实测

在用户实际浏览器打开 [BrowserLeaks DNS](https://browserleaks.com/dns)，等待“Found … Servers”结果完成，记录全部解析器所在地、运营商、测试浏览器与页面出口。没有完整结果不能判定通过；IAB测试不能冒称所有 Chrome profile 都已检查。

海外测试出现中国DNS时，检查运行配置 dns.enable、nameserver、nameserver-policy、GUI DNS覆盖以及 TUN 的 `dns-hijack: [any:53, tcp://any:53]`；再看浏览器自定义 Secure DNS、浏览器扩展、VPN等覆盖。不要为通过测试而禁用TLS验证或忽略证书警告。

macOS 的 `scutil --dns` 可能显示客户端用于被 TUN 接管的公共 DNS（本次出现过 114 DNS）。**配置里出现国内DNS不是泄漏证据**：检查 UDP和TCP实际查询是否被接管、海外查询的远端解析器是否在海外。国内站点和机场入口引导DNS按设计可在国内直连，这保证海外断线时国内还能访问。

可向系统当前使用的DNS地址运行 `dig @<地址> www.cloudflare.com A +short` 及 `dig +tcp ...`；fake-ip 返回且核心有接管证据可佐证53端口接管。不要只凭DNS返回一条合法IP判定没有泄漏。

## 系统代理

通过 Clash 设置关闭系统代理和相关代理守护，保留 TUN。然后检查：

```bash
scutil --proxy | grep -E 'HTTPEnable|HTTPSEnable|SOCKSEnable'
```

三项均应为0。若另有 PAC/WPAD 或其他客户端正在重开代理，应定位来源，不要批量关掉不相关网络服务。设置开关、活动网络服务状态和重启后持久性需一致。

## 清理终端／工具

先 `hardening.py audit`，本地报告只显示键名、文件、行号和是否存在，不输出值。检查 shell 启动文件及显式source、进程继承环境、launchctl、npm、Git（含URL级）、所有用户相关的 Claude 配置目录。`CLAUDE_CONFIG_DIR` 账号隔离别名不是中转；多个账号目录都要检查。

`hardening.py clean --apply` 只删审核过的简单独立 proxy／Anthropic BASE URL 赋值、npm/Git精确代理键、Claude env中的对应项。条件块、函数、复杂别名、`export A=... B=...`、命令串、动态source等必须人工审查，不能用一个宽泛grep/sed删除整行。保留 `ANTHROPIC_API_KEY`、auth token、models、plugins、hooks、permissions 和正常账号别名。代理配置本身不证明某账号曾经用中转，也不构成平台封禁风险的充分证据。

launchctl值若确认是残留，仅对确认的键 `launchctl unsetenv <键名>`；此前记录其值到私有恢复资料而不打印。系统环境值和包含复杂脚本的残留必须在最终报告列明，不能因为自动脚本没删就说全部干净。

已启动的终端和应用保留旧环境；删除 `.zshrc` 不会修改父进程。完成后关闭重开终端及 Claude Code。现有终端可执行：

```bash
unset http_proxy https_proxy all_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY no_proxy NO_PROXY
```

只在确认存在且确属中转时再 unset 对应 BASE URL 键。新的 login interactive shell 应不再生成残留。运行 `fresh-shell` 时清除测试父进程的继承代理值，并明确该隔离条件，不能假称既有父进程也已经清空。

所有清理都有独立文件备份和哈希校验；恢复发现后续编辑先停下，不能覆盖新内容。
