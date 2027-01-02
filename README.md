# Energetic3906/rule

自托管、双端通用（Surge / Mihomo / Stash 等）的每日自动构建代理规则仓库。

## 一、核心产物说明

### 1. 根目录兼容产物

- **`CN-ip-cidr.mrs` / `Country.mmdb` / `all_cn.txt` / `all_cn_ipv6.txt`**（仅包含 CN）：
  - **IPv4 数据来源**：[`gaoyifan/china-operator-ip`](https://github.com/gaoyifan/china-operator-ip) ∪ [`chnroutes2`](https://github.com/misakaio/chnroutes2)（自动拉取容灾，不含 `ispip.clang.cn` 登记表误判段），并扣除手动排除列表（`94.118.188.0/23`）。
  - **IPv6 数据来源**：纯 [`gaoyifan/china-operator-ip`](https://github.com/gaoyifan/china-operator-ip)（`china6.txt`）。
- **`geosite.list`**（仅用于 DNS 分流，不能用来代理分流）：
  - **数据来源**：[`felixonmars/dnsmasq-china-list`](https://github.com/felixonmars/dnsmasq-china-list)（`accelerated-domains.china.conf`）。
  - **筛选与排序**：使用 **Cisco Umbrella Top 1M** 域名列表按排名升序筛选主域名（eTLD+1）；剔除国外及 Windows 等排除域名（精确后缀边界匹配 + 关键词匹配）；支持手动绕过 Top 1M 添加后缀（如 `.cn` 与中文顶级域）。
- **`white.list` / `adblock.list`**：个人手工维护的单一真源（构建时自动扣减 `white.list`、自动合并 `adblock.list` 并同步生成过渡文件 `adblock.yaml`；推送修改会自动触发构建）。
- **`AdvertisingLite.list` / `adblock.yaml`**：过渡期保留文件（客户端建议切换至下方 `rules/`）。

### 2. `rules/` 统一通用规则目录（不区分 Surge / Mihomo）

所有 `.list` 均为 Surge 与 Mihomo（`behavior: classical, format: text`）通用语法（自动剔除 `URL-REGEX` 与 `PROTOCOL,` 不兼容规则）；同步由 CI 编译提供 Mihomo 原生 `.mrs` 二进制加速版。

| 文件 | 用途 | 备注 |
| :--- | :--- | :--- |
| `rules/Reject_Drop.list` | 高频遥测风暴（`REJECT-DROP`） | 已自动扣减 `white.list` |
| `rules/Reject_NoDrop.list` | PCDN 域名（`REJECT-NO-DROP` / `REJECT`） | 已去除 `PROTOCOL,UDP` |
| `rules/Reject.list` / `Reject.mrs` | 纯域名去广告主力（约 15.7 万条） | 已合并 `adblock.list`、扣减 `white.list` 及 `Reject_NoDrop` 冲突 |
| `rules/Reject_Rules.list` | 关键词 / 通配符 / 进程 / HTTPDNS IP(`no-resolve`) / 强制域 | 已去除与 `Reject.list` 重复的纯域名 |
| `rules/Reject_IP.list` | 解析后拦截 `bogus-nxdomain` / 僵尸网络 C2 IP & ASN | 必须放在所有非 IP 规则之后 |
| `rules/Apple.list` | **全覆盖苹果单文件**（服务 + CDN + CN + Apple Intelligence + 进程 + IPv4/IPv6 `/32`，全带 `no-resolve`） | 适合随时切换不同地区节点购买礼品卡，零 IP 漂移 |
| `rules/Apple_AI.list` | 仅 Apple Intelligence（5 条，可选置顶覆盖） | 平时 `Apple` 选 `DIRECT` 时可单独走代理 |
| `rules/Apple_CN.list` | 仅云上贵州与国区地图（9 条，可选置顶 `DIRECT`） | 不含 `store.apple.com`，不影响外区买礼品卡 |
| `rules/Lan.list` | 局域网与保留域名（含 `.internal`、`home.arpa`、`ts.net`、`miwifi.com`） | — |
| `rules/Lan_IP.list` / `Lan_IP.mrs` | 私有与保留 IPv4/IPv6（含 `240/4`、`255.255.255.255/32`、`ff00::/8`、`::/128`） | **不含 `198.18.0.0/15`**，避免误伤 Fake-IP |
| `rules/geosite.mrs` | `geosite.list` 同源二进制版 | 供 Mihomo `domain` 规则集挂载 |
| `rules/manifest.json` | 构建时间、各上游命中源、条数与 SHA256 | 用于防空熔断校验 |

---

## 二、客户端挂载示例

### Surge

```ini
# 非 IP 规则区（统一在前，防 DNS 泄漏）
RULE-SET,https://raw.githubusercontent.com/Energetic3906/rule/main/rules/Reject_Drop.list,REJECT-DROP,pre-matching
RULE-SET,https://raw.githubusercontent.com/Energetic3906/rule/main/rules/Reject_NoDrop.list,REJECT-NO-DROP
RULE-SET,https://raw.githubusercontent.com/Energetic3906/rule/main/rules/Reject.list,REJECT,extended-matching
RULE-SET,https://raw.githubusercontent.com/Energetic3906/rule/main/rules/Reject_Rules.list,REJECT,extended-matching

# Apple 全覆盖（买礼品卡时直接切换 Apple 策略组到目标地区节点）
# RULE-SET,https://raw.githubusercontent.com/Energetic3906/rule/main/rules/Apple_AI.list,Proxy
# RULE-SET,https://raw.githubusercontent.com/Energetic3906/rule/main/rules/Apple_CN.list,DIRECT
RULE-SET,https://raw.githubusercontent.com/Energetic3906/rule/main/rules/Apple.list,Apple

# LAN 与直连（white.list 中的招行 cmb.pb 已并入 direct.list）
RULE-SET,https://raw.githubusercontent.com/Energetic3906/rule/main/rules/Lan.list,DIRECT
RULE-SET,https://raw.githubusercontent.com/Energetic3906/rule/main/direct.list,DIRECT

# IP 规则区（统一置底）
RULE-SET,https://raw.githubusercontent.com/Energetic3906/rule/main/rules/Reject_IP.list,REJECT-DROP
RULE-SET,https://raw.githubusercontent.com/Energetic3906/rule/main/rules/Lan_IP.list,DIRECT
```

### Mihomo（建议对大文件与纯 IP 文件直接用 `.mrs`）

- 纯域名/纯 IP 挂载 `.mrs`：`rules/Reject.mrs`（`behavior: domain`）、`rules/Lan_IP.mrs`（`behavior: ipcidr`）、`rules/geosite.mrs`（`behavior: domain`）、`CN-ip-cidr.mrs`（`behavior: ipcidr`）。
- 其余小体量规则直接挂载通用 `rules/*.list`（`behavior: classical, format: text`）。

---

## 三、上游来源与开源协议

本仓库构建脚本采用 **4 级镜像容灾拉取**（`SukkaLab/ruleset.skk.moe` → `ruleset.skk.moe` → `ruleset-mirror.skk.moe` → `gitlab.com/SukkaW/ruleset.skk.moe`）并配备条数下限与 70% 暴跌熔断保护，仅分发构建结果。

- [`SukkaW/Surge`](https://github.com/SukkaW/Surge)（衍生规则遵循 **AGPL-3.0**）
- [`misakaio/chnroutes2`](https://github.com/misakaio/chnroutes2) / `chnroutes2.cdn.skk.moe`（IPv4 补充遵循 **CC BY-SA 2.0**）
- [`gaoyifan/china-operator-ip`](https://github.com/gaoyifan/china-operator-ip)（**MIT**）
- [`felixonmars/dnsmasq-china-list`](https://github.com/felixonmars/dnsmasq-china-list)（**WTFPL**）
