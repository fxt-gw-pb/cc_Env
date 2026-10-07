# macOS / Clash Verge Rev 适配

先发现，后写入。默认路径只是线索：

- 应用：`/Applications/Clash Verge.app`，读取 bundle 版本、实际进程和核心版本。
- 用户目录：`~/Library/Application Support/io.github.clash-verge-rev.clash-verge-rev`。
- `profiles.yaml` 保存 current、remote/local 项和各项 option.script/merge/rules/proxies/groups。
- `config.yaml` 保存应用接管的核心设置；`verge.yaml` 保存 GUI 开关；`clash-verge.yaml` 是生成配置，直接编辑不能持久。
- 服务运行目录通常 `/Library/Application Support/clash-verge-service/users/<实际UID>/runtime`；控制 socket 通常 `/var/run/clash-verge-service/users/<实际UID>/verge-mihomo.sock`。绝不硬编码某台电脑的 UID。

通过 UI 的“打开配置目录／运行配置”、进程参数、核心 API `/configs` `/version` `/proxies` `/rules` 对照。API secret 若有，只从本地文件读取，不作为命令行参数打印。不要把控制口开放到公网来方便操作。

## 备份与运行目录权限

`verge.py backup` 对客户端目录完整打包，记录 SHA256；`--runtime-dir` 可同时打包服务运行目录。读取被系统权限阻挡时，先完成用户可读目录备份，再准备只读复制运行目录的最小本机命令供用户输入管理员密码。不能把密码送给助手，也不能声称服务备份已完成。

停下客户端 UI 后获取最终稳定快照，再 stage/apply，可避免订阅自动更新和客户端回写竞争。进程未退出脚本拒绝修改；客户端退出时 TUN 可能停止，不能把该状态当成“节点断线不回落”测试。Skill 的目标是运行时规则内拒绝，未安装系统防火墙开关。

## 2.5.5 的实际扩展顺序

订阅原文 → rules/proxies/groups 的增删编辑 → 应用设置与内建修正/TUN → 全局 Merge → 全局 Script → 本订阅 Merge → 本订阅 Script → 应用管理字段回写。

全局 Script **不是最后一层**。本次过程最重要的经验就是不能仅改 `profiles/Script.js` 后就宣布完成：旧的本地脚本会再覆盖规则和 DNS。适配器保存原 script 引用，为每份订阅创建独立的最终 script；用闭包先调用原 main，再应用本 Skill 策略。原脚本文件不改名、不改写，不用正则替换 JavaScript 函数名。重复运行依据私有状态文件解除上一层受管包装，避免叠加。

2.5.5 中，应用 DNS GUI 已填写的字段会在最后覆盖脚本。因此需关闭全局及当前各订阅的 GUI DNS 覆盖，并检查 `profile_dns_settings`；应用层设 mode=rule、TUN开、dns-hijack含 UDP/TCP 53。GUI 所有权字段不能靠JS强改。适配器保持原端口/MTU/已有TUN栈，栈不工作时结合本机证据调整，不给所有机器硬套 Mixed/gVisor。

该版本边界以固定 tag 源码为准：[AuthoritativeFields::enforce](https://github.com/clash-verge-rev/clash-verge-rev/blob/v2.5.5/src-tauri/src/enhance/mod.rs#L332-L356) 及 [DNS 在 Merge/Script 后覆写的测试](https://github.com/clash-verge-rev/clash-verge-rev/blob/v2.5.5/src-tauri/src/enhance/mod.rs#L1442-L1520)。较新的官网扩展说明不能直接替代 2.5.5 的机制；升级后重新核对源码顺序与真实生成配置，不凭网页顺序更改现有末端覆写。

`verge.py stage` 是受支持版本的离线近似，涉及内建修正、GUI派生字段、动态provider时以客户端真实生成结果为准。每个订阅都必须激活并读核心验证；不要只看离线脚本，也不要只看当前一个订阅。激活后显式确认上游选中节点，防历史 `store-selected` 缓存优先于配置默认值。

原始订阅刷新后仍保留 option.script 链接，节点集合从最新 config.proxies 计算。新增订阅不在本次清单里，需重新运行 Skill 纳入；客户端重建/导入覆盖元数据后也应重新审计。

参考：[官方扩展配置说明](https://www.clashverge.dev/guide/extend.html)、[v2.5.5 enhance 实现](https://github.com/clash-verge-rev/clash-verge-rev/blob/v2.5.5/src-tauri/src/enhance/mod.rs)、[合并语义](https://github.com/clash-verge-rev/clash-verge-rev/blob/v2.5.5/src-tauri/src/enhance/merge.rs)。
