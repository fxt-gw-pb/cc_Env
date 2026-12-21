# 执行命令、阶段与验收

命令中的目录和节点都是**运行时发现的值**。先读取 Skill，再执行；这不是一个可以不看状态就粘贴的全部安装脚本。

## 0. 可选前置清理

首先按 [主 Skill](../SKILL.md) 询问是否先运行关联的 [claude-cleanup](claude-cleanup.md)。选择跳过就继续本流程；选择先清理则先读取并核实外部 Skill，完成审计、备份和用户选择的交互确认，再进入静态代理信息收集。仅提出前置问题不会执行清理，也不会授权删除或重置全部状态。用户在本轮已经明确选择时沿用该选择。

## 本地运行目录和依赖

把 `SKILL_DIR` 设为安装后的 Skill 绝对路径，把 `RUN_DIR` 设为本次独立私有目录（Git仓库之外），使用已确认的 Python 3.11+：

```bash
umask 077
mkdir -p "$RUN_DIR"
chmod 700 "$RUN_DIR"
python3 -m venv "$RUN_DIR/venv"
"$RUN_DIR/venv/bin/python" -m pip install -r "$SKILL_DIR/scripts/requirements.txt"
```

已有满足要求的本地Python/PyYAML即可复用，不必创建venv；以下 `python3` 替换为该环境的 Python。确认 `node --version` 至少18，并找出实际 Mihomo 二进制。不要下载和执行来源不明的“万能修复”脚本。

## 1. 提问、发现、备份

完成可选前置选择后，收集协议、IP/主机、端口及账号信息；密码按 Skill 的安全输入方式填写：

```bash
python3 "$SKILL_DIR/scripts/credentials.py" --out "$RUN_DIR/credentials.json"
python3 "$SKILL_DIR/scripts/verge.py" inventory --root "$CLASH_DIR" --out "$RUN_DIR/inventory.json"
python3 "$SKILL_DIR/scripts/hardening.py" audit --home "$HOME" --out "$RUN_DIR/terminal-before.json"
```

核对UI与核心API发现的活动配置、版本和UID。盘点结果给用户看名称/数量/当前选中，不展示订阅URL或账号。`inventory` 只在本地输出完整节点名称。

客户端停止回写后做完整配置快照：

```bash
python3 "$SKILL_DIR/scripts/verge.py" backup --root "$CLASH_DIR" --out "$RUN_DIR/before-split" --runtime-dir "$SERVICE_RUNTIME_DIR"
```

服务目录权限不足就先单独备份可读客户端目录，按 `macos-verge.md` 补只读服务备份；对范围如实说明。不要让 `sudo` 执行整个网络配置 Skill。之后链式阶段再创建 `before-chain` 备份，不能复用某次安装的备份作另一事务基线。

## 2. 锁定名单和逐订阅计划

```bash
python3 "$SKILL_DIR/scripts/rules.py" fetch --cache "$RUN_DIR/rule-cache" --lock "$RUN_DIR/sources.lock.json" --output "$RUN_DIR/rules.local.json"
```

离线重现追加 `--offline`；明确更新名单才加 `--refresh-lock`。核对国内站点和 apple.com/outlook.com/claude.ai 等海外测试样例，以及海外子域例外。

本地 `plan.local.json` 示例（profile UID、node name必须来自实际盘点；下面是虚构示意）：

```json
{
  "verified_verge_version": "2.5.5",
  "stage": "split",
  "profiles": {
    "PROFILE_UID_FROM_INVENTORY": {
      "reviewed": true,
      "preferred_node": "EXACT_EXISTING_NODE_NAME",
      "approved_lan_rules": [],
      "approved_lan_providers": {},
      "approved_node_dns_policy": {},
      "provider_nodes": {},
      "provider_bootstrap": {},
      "verified_capabilities": {"udp": false, "literal_ipv6": false}
    }
  }
}
```

`reviewed:true` 表示执行者已经检查该订阅的原LAN规则、选择、provider和DNS，不是跳过检查的按钮。每个remote/local UID恰好一项。不得因示例数组为空就丢弃原有LAN规则；明确保留到 `approved_lan_rules`／其对应provider。专用节点DNS仅放审核后的 `approved_node_dns_policy`；审核包含 DNS 开启时的解析与实际连接，不能只检查原订阅里是否存在。若发生重连／首跳超时，运行 [node-dns.md](node-dns.md) 的原策略→精确替代→原策略复测，再将有证据的精确条目写回本地 plan。provider快照须读取本地provider缓存并核对，不能凭空填 `cached:true`。

手动选择的组无唯一已有选择时询问用户；确实未知可设 `preferred_node:null`，此时海外拒绝，不能标网络验收完成。链式阶段自动选节点时不需要 `preferred_node`。已配置的上游组优先使用其运行选择，不能仅根据GLOBAL的旧值猜测。原始节点含未知类型也保留，核心不支持时明确停止适配该项。

`upstream_failover` 只影响链式阶段，可省略（默认自动选节点）；设 `false` 为纯手动 select；也可写对象覆盖下列字段，未知字段直接拒绝：

| 字段 | 默认 | 含义 |
|---|---|---|
| `url`／`expected_status` | `http://ec2.us-west-1.amazonaws.com/ping`／`"200"`（自定义 `url` 时默认 `"204"`） | 探测地址和预期状态，见下。用 HTTP 是因为每次只有约 0.4 KB，HTTPS 约 7 KB；不能指向 Claude／Anthropic |
| `interval` | 30 秒；候选超过 60 个时 60 秒 | 每轮探测全部候选（30–86400） |
| `timeout` | 5000 毫秒 | 单次探测超时 |
| `max_failed_times` | 2 | 连续拨号失败几次立即重测 |
| `tolerance` | 300 毫秒 | 别的节点快出这么多才换；太小会频繁换节点 |
| `max_rate` | 1 | 节点名里写的流量倍率超过它就不进自动候选，只能手选；剩下不足 5 个时不按倍率筛 |
| `exclude_nodes` | `[]` | 完整节点名；不进自动候选，仍可手选，逐节点测试仍会测 |

**探测地址要选离静态出口近的单一地区主机。** 默认值适合出口在美国西部的情况；出口在别处时换成对应 AWS 地区，如 `ec2.us-east-1`、`ec2.ap-northeast-1`。不要用 `gstatic` 这类全球就近接入的地址：它只测到离节点最近的机房。一次实测（20 个左右节点）中，它与经静态出口访问 Claude 的往返时间几乎无关（秩相关约 0.1，美国西部主机约 0.9），还把一个 60 次里 57 次连不上 Claude 的节点排在最快。核心用 HEAD 请求探测，换地址前先用 `curl -I` 经节点确认返回预期状态；只应答 GET 的地址会让全部节点被判失效。

流量／到期／官网等提示类节点和指向本机的占位节点自动排除，也不列在手选列表里。名称含美国、日本的节点排在前面，探测地址本身故障时核心会用自动组的第一个。可见组完整列表每 300 秒探测一次，超过 60 个节点时每 1800 秒，因为候选外的高倍率节点探测也按倍率计流量；自动候选仍按 `interval` 探测。另有一个隐藏组每 15 秒只复查自动组，让可见组在换好节点后尽快回到自动。组名可用 `group_names.auto`、`group_names.watch` 改，默认 `UPSTREAM-AUTO`、`UPSTREAM-WATCH`。

另有两个可选项，与 `preferred_node` 同级：

| 字段 | 默认 | 含义 |
|---|---|---|
| `auto_lists` | `false` | 设 `true` 后增加每天自动更新的国内／海外大名单，取舍见 [routing.md](routing.md) |
| `upstream_only_rules` | `[]` | 只走原节点、不经过静态出口的站点，只在链式阶段生效 |

`upstream_only_rules` 有两种用途。一是静态 ISP 服务商屏蔽的站点：表现为 TLS 握手即断，而同一节点不经静态出口却正常；有的服务商会屏蔽各国政府网站（包括 PubMed／NCBI）。二是不用登录的大文件下载站，静态出口带宽往往远低于机场节点。先经两条路径各测一次再写，例如：

```json
"upstream_only_rules": [
  "DOMAIN-REGEX,(^|\\.)gov$",
  "DOMAIN-REGEX,\\.(gov|govt|gouv|gob|go)\\.[a-z]{2}$",
  "DOMAIN,download.pytorch.org",
  "DOMAIN,download-r2.pytorch.org",
  "DOMAIN,repo.anaconda.com",
  "DOMAIN,conda.anaconda.org",
  "DOMAIN,files.pythonhosted.org"
]
```

只接受 `DOMAIN`、`DOMAIN-SUFFIX`、`DOMAIN-REGEX`，表达式里不能有逗号；覆盖 Claude 或范围过宽时停止生成。这些站点看到的是会变的机场 IP，需要登录或对 IP 敏感的站点不要放进来。

## 3. 先验证分流

```bash
python3 "$SKILL_DIR/scripts/verge.py" stage --root "$CLASH_DIR" --plan "$RUN_DIR/plan.local.json" --rules "$RUN_DIR/rules.local.json" --out "$RUN_DIR/stage-split"
```

对 `stage.json` 的**每份** effective.yaml 运行安装核心 `-t -d <独立数据目录> -f <effective.yaml>`。数据目录不能是正在使用的service目录；provider cache可只读复制。用 `verify.py audit --offline --config ... --report ...` 先查生成配置。只有核心语法与结构全部合格才安装。

```bash
python3 "$SKILL_DIR/scripts/verge.py" apply --stage "$RUN_DIR/stage-split" --backup "$RUN_DIR/before-split" --apply
```

应用前需通过UI退出Clash；脚本会检查未退出就拒绝。退出期间 TUN 关闭，海外流量会直连：先提醒用户停掉不能直连的应用。重开后激活每份订阅，核对规则模式、TUN、生成DNS、上游组类型（自动选节点为 Fallback 且第一项是自动组，否则 Selector）和当前选择；系统代理可以在最终阶段关，也可在确认TUN健康后提前关。先验证国内DIRECT、Claude走首跳、首跳失败不直连。

若当前机器已经完整链式配置，先审计原分流阶段，不要拆掉静态链来“重演”历史。`process-history.md` 说明历史顺序，Skill必须满足最终目标而不是强迫不必要的网络中断。

## 4. 链式阶段

把plan的stage改成 `static-chain`，保持每份订阅的首选和已审核信息：

```bash
python3 "$SKILL_DIR/scripts/verge.py" stage --root "$CLASH_DIR" --plan "$RUN_DIR/plan.local.json" --rules "$RUN_DIR/rules.local.json" --credentials "$RUN_DIR/credentials.json" --out "$RUN_DIR/stage-chain"
```

这个步骤只生成文件。先独立核心验证一个健康首跳是否能连上静态代理；`verify.py isolated-node` 无expected-exit-ip时只记录观察，状态不得算passed。静态入口IP不一定等于出口IP。确认后将预期出口记录在本地，逐一检查**所有**订阅／节点：

```bash
python3 "$SKILL_DIR/scripts/batch_verify.py" --stage "$RUN_DIR/stage-chain" --core "$MIHOMO" --interface "$PHYSICAL_INTERFACE" --expected-exit-ip "$EXPECTED_EXIT_IP" --out "$RUN_DIR/all-nodes-results"
```

批处理按订阅和节点串行启动隔离核心；原节点、effective节点及provider快照全部纳入，`summary.json` 记录覆盖和网络结果。provider清单缺失也产生not-tested行，不能算覆盖完成。`--limit N` 可用于先小范围检查，余下节点保留not-tested，之后仍需完成全部。自动选节点时单轮通过不够：至少换时段重复几轮（每轮用新的 `--out`），把多次到不了静态出口的节点写进 `exclude_nodes` 后重新生成 stage。静态阶段没有已确认expected IP时不发起批测；分流阶段可省略但保留单项验证器的证据不足状态。详细命令见 `verification.md`。链式稳定后创建新的完整 `before-chain` 备份，再按上节apply方式安装该stage。

安装每份订阅的末端覆写后，客户端真实生成的配置还必须逐一激活核对。原订阅节点新增会重新被脚本纳入。新导入的订阅 profile 没有这些覆写，**激活前**先重新运行此Skill补上，否则它会按机场自带的规则和出口运行；补完后把它生成的规则、DNS、TUN、静态出口与已有订阅逐项对比，只应有节点和节点专用 DNS 不同。订阅自带的 `sniffer`、`geox-url`、geo 自动更新和 TUN IPv6 地址会被去掉。手动选择的组缺少选中节点时把保存选择改为REJECT并检查core cache，不允许自动落到未知节点或DIRECT。

## 5. 网络与两段故障

所有CLI请求显式去掉envproxy，验证TUN能独立工作。国内站点成功还要有DIRECT路由证据，Claude/出口trace要有末端组证据和实际IP。IPv4、可用的fake-IP IPv6域名流分别记录；不能用一个HTTP200泛称服务登录/账号功能正常。

已有 Claude 错误的分诊与可选低频网络测时见 [verification.md](verification.md)；不增加登录、token 刷新或推理／会话验收项。

`verify.py isolated-fault` 是安全的隔离核心双段故障验证；它不代表用户系统的TUN故障已经通过。先确认该隔离测试通过，再取得服务实际有效配置的完整私有副本，按 `verification.md` 执行：

```bash
python3 "$SKILL_DIR/scripts/verify.py" live-fault --allow-live-fault --config "$REAL_RUNTIME_SNAPSHOT" --expected-exit-ip "$EXPECTED_EXIT_IP" --recovery-dir "$RUN_DIR/live-fault-recovery" --report "$RUN_DIR/live-fault.json"
```

真实snapshot和core预检不一致会拒绝，不能为了过检查填假字段。独立看门狗armed后才开始两段故障，每次恢复并复测；live模式不杀系统核心。取得所需变更和临时断线测试授权后按范围执行，不重复询问；未准备恢复不得主动断网。报告与恢复目录均须全新、在Git仓库外。

## 6. 最后加固

按 `hardening.md` 做BrowserLeaks实际浏览器测试、关闭系统代理及守护、保留TUN。核对 `scutil`，再应用已审查残留清单：

```bash
python3 "$SKILL_DIR/scripts/hardening.py" clean --home "$HOME" --report "$RUN_DIR/terminal-before.json" --backup "$RUN_DIR/before-terminal-clean" --apply
python3 "$SKILL_DIR/scripts/hardening.py" fresh-shell --home "$HOME" --out "$RUN_DIR/terminal-after.json"
```

报告被其他编辑改变时重新审计，不能强制跳过哈希。所有manual项逐项解决或列为未完成。重开终端／Claude Code，说明已启动的旧父进程仍可能保留变量。

## 7. 恢复入口

每次 `verge.py backup` 生成一个对应的 `restore.command`。安装后执行前置校验：

```bash
python3 "$SKILL_DIR/scripts/verge.py" restore --backup "$RUN_DIR/before-chain" --check
```

恢复链式前：通过UI退出Clash，运行 `before-chain/restore.command`，再通过UI重开，检查分流、原首选和出口。要恢复分流前，先恢复链式阶段，再运行 `before-split/restore.command`。有后续用户修改时拒绝覆盖，先合并差异。

终端恢复独立执行：

```bash
python3 "$SKILL_DIR/scripts/hardening.py" restore --backup "$RUN_DIR/before-terminal-clean" --apply
```

最终在私有运行目录生成 `恢复本次全部修改.command`，以安全shell quoting调用**实际完成的阶段**，逆序恢复terminal→chain→split；`set -eu`，任何一项失败立即停。可先对所有阶段做只读预检，不执行真实恢复；不要为了测试恢复破坏最终配置。未执行的阶段不要写进命令。运行前退出客户端，完成后重开；UI单独改过但未纳入stage的项（如系统代理开关）应补记录并恢复。恢复入口不得包含密码或重复输入订阅URL。

## 验收表

报告逐项写 `passed / failed / unavailable / not-tested`，没有证据就不填passed。

| 项目 | 必要证据 |
|---|---|
| 可选Claude清理前置 | 用户选择执行或跳过；执行时记录外部Skill版本、实际完成项与其独立备份／恢复资料 |
| 备份与恢复 | 客户端+服务范围、哈希、恢复预检、绝对路径 |
| 全部当前订阅配置覆盖 | 原清单UID数=已配置UID数，原节点定义/订阅URL保持，provider覆盖 |
| 每个节点网络结果 | 首跳名、订阅、静态出口观察、状态/失败原因；不通不删 |
| 规则与DNS | 每订阅真实运行的末端MATCH、DIRECT边界、DNS绑定、无不安全回落 |
| 节点入口DNS | DNS开启时的节点解析与拨号，专用策略审核；有修复时给出受控比较、精确范围及持久生效证据 |
| 国内域名和IP | 成功响应+对应DIRECT规则日志 |
| Claude和终端出口 | TUN类型/路由+独立trace实际IP，代理环境变量已禁用 |
| 网络速度对照（可选） | 固定末端/公开测点的少量手动样本，逐次耗时、失败比例与时段；不触发模型请求 |
| IPv6/UDP | 支持则真实端到端验证，不支持则海外REJECT、国内保留 |
| 两段断线 | 健康基线→明确拒绝注入→国内成功/海外失败→恢复健康，watchdog状态 |
| DNS泄漏 | 浏览器完整结果的解析器国家/运营商，无中国解析器出现在海外测试 |
| Mac系统代理 | HTTP/HTTPS/SOCKS启用值0，TUN仍开启 |
| 终端中转残留 | 文件+launchctl+npm+Git+多个Claude目录，新shell，manual未解决项 |

结束时恢复用户指定的活动订阅／首跳，并再次确认静态出口。资料保存私有本地，不上传验证报告或生成配置到公共仓库。
