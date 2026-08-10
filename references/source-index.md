# poc-lib 产品索引 (Source Index)

> 快速将产品 / 厂商名称映射到 poc-lib 条目。当给定产品名时，AI 可即时定位相关 POC、漏洞类型、FOFA 查询与源文件 URL。
>
> 源仓库: https://github.com/yangyu91/poc-lib
> 条目总数: 7468（去重后）

---

## 源仓库结构

| 文件 | 用途 |
|------|------|
| `INDEX.md` | 完整索引，每行格式: `ID \| severity \| type \| CVE \| vuln_name` |
| `by_type/<type>.md` | 按漏洞类型分组的详细 POC 条目（如 `by_type/RCE.md`） |
| `by_severity/<level>.md` | 按严重等级分组的详细条目（严重 / 高危 / 中危 / 低危） |
| `poc_library.json` | 完整机读 JSON dump（全部 7468 条） |

### 17 种漏洞类型 → 对应源文件

| 漏洞类型 | 源文件 | 漏洞类型 | 源文件 |
|----------|--------|----------|--------|
| RCE | `by_type/RCE.md` | 未授权访问 | `by_type/未授权访问.md` |
| SQL注入 | `by_type/SQL注入.md` | 信息泄露 | `by_type/信息泄露.md` |
| 反序列化 | `by_type/反序列化.md` | SSRF | `by_type/SSRF.md` |
| 文件上传 | `by_type/文件上传.md` | 弱口令 | `by_type/弱口令.md` |
| 文件读取 | `by_type/文件读取.md` | XXE | `by_type/XXE.md` |
| 命令注入 | `by_type/命令注入.md` | SSTI | `by_type/SSTI.md` |
| 认证绕过 | `by_type/认证绕过.md` | XSS | `by_type/XSS.md` |
| 权限绕过 | `by_type/权限绕过.md` | LDAP注入 | `by_type/LDAP注入.md` |

> 备注: 部分产品条目涉及 `JNDI注入` / `Fastjson反序列化`，通常归入 `反序列化` 或 `RCE` 分组；`文件删除` 类操作多并入 `RCE` 或 `命令注入`。检索时若目标类型文件未命中，请交叉检查 `RCE.md` 与 `反序列化.md`。

---

## 如何检索源库 (How to Search the Source)

三步定位法（推荐 AI 流程化执行）:

### 步骤 1 — 在 INDEX.md 中检索
打开 `https://github.com/yangyu91/poc-lib/blob/main/INDEX.md`，按以下任一关键词检索:
- 产品 / 厂商名（如 `用友`、`海康威视`、`Apache OFBiz`）
- CVE 编号（如 `CVE-2024-4577`）
- 漏洞名关键词（如 `任意文件上传`、`反序列化`）

INDEX.md 每行格式: `ID | severity | type | CVE | vuln_name`

### 步骤 2 — 记录 ID 与 type
从命中行提取:
- **ID**: 数字编号（如 `1698`）
- **type**: 漏洞类型（如 `RCE`、`SQL注入`）
- **severity**: 严重等级（严重 / 高危 / 中危 / 低危）

### 步骤 3 — 打开 by_type 文件定位详细 POC
打开 `https://github.com/yangyu91/poc-lib/blob/main/by_type/<type>.md`（如 `by_type/RCE.md`），在页面内搜索:
- `### <vuln_name>`（漏洞名小标题）
- 或直接搜索 ID 数字（如 `1698`）

找到完整 POC 条目后，核验请求模板、Payload 与验证逻辑再执行。

> **安全提示**: 源 POC 可能含误差或后门（goby-poc 源明确提示“是否含有后门和重复自行判断”）。执行前务必阅读源代码核验。

---

## 一、国产 OA / ERP 系统（主要攻击面）

### 用友 (UFIDA) NC / NC Cloud / U8
- **FOFA**: `app="用友-UFIDA-NC"`
- **Vuln Types**: RCE, SQL注入, 反序列化, XXE, 文件读取
- **Key IDs**: 128, 129, 130, 131, 132, 133, 134, 135, 136, 137, 138, 139, 140, 141, 142, 143, 144, 145, 146, 147, 148, 149, 150, 151, 152, 153, 154, 155, 156, 2394, 2395, 2396, 2397, 2398, 2399, 4935
- **Source**:
  - https://github.com/yangyu91/poc-lib/blob/main/by_type/RCE.md
  - https://github.com/yangyu91/poc-lib/blob/main/by_type/SQL注入.md
  - https://github.com/yangyu91/poc-lib/blob/main/by_type/反序列化.md
  - https://github.com/yangyu91/poc-lib/blob/main/by_type/XXE.md
  - https://github.com/yangyu91/poc-lib/blob/main/by_type/文件读取.md

### 泛微 (Weaver) E-Cology / E-Office / E-Mobile
- **FOFA**: `app=" Weaver-OA"` / `app="泛微-云桥e-Bridge"` / `body="wui/index.html"`（不同子产品指纹各异，建议多信号组合）
- **Vuln Types**: RCE, SQL注入, 文件读取, SSRF
- **Key IDs**: 104, 105, 106, 107, 108, 109, 110, 111, 112, 1624, 1625, 1626, 1627, 1628, 1629, 1630, 1631, 1632, 1633, 1634, 1635, 1636, 1637, 1638, 1639, 1640, 1641, 1642, 1643, 1644, 1645, 1646, 1647, 1648, 1649, 1650, 1651, 1652, 1653, 1654, 1655, 1656, 2364, 2381, 4553
- **Source**:
  - https://github.com/yangyu91/poc-lib/blob/main/by_type/RCE.md
  - https://github.com/yangyu91/poc-lib/blob/main/by_type/SQL注入.md
  - https://github.com/yangyu91/poc-lib/blob/main/by_type/文件读取.md
  - https://github.com/yangyu91/poc-lib/blob/main/by_type/SSRF.md

### 致远 (Seeyon) OA
- **FOFA**: `app="致远A8"` / `app="致远互联-OA"` / `title="致远A8-V5协同管理软件"`
- **Vuln Types**: RCE, SQL注入, 信息泄露, 文件上传
- **Key IDs**: 169, 170, 171, 172, 2014, 2027, 2417, 5142
- **Source**:
  - https://github.com/yangyu91/poc-lib/blob/main/by_type/RCE.md
  - https://github.com/yangyu91/poc-lib/blob/main/by_type/SQL注入.md
  - https://github.com/yangyu91/poc-lib/blob/main/by_type/信息泄露.md
  - https://github.com/yangyu91/poc-lib/blob/main/by_type/文件上传.md

### 金和 (Jinhe) OA C6
- **FOFA**: `app="金和网络-金和OA"`
- **Vuln Types**: XXE, SQL注入
- **Key IDs**: 184, 5334
- **Source**:
  - https://github.com/yangyu91/poc-lib/blob/main/by_type/XXE.md
  - https://github.com/yangyu91/poc-lib/blob/main/by_type/SQL注入.md

### 通达 (Tongda) OA
- **FOFA**: `app="通达OA"` / `body="通达OA"` / `title="通达OA"`
- **Vuln Types**: RCE, 文件删除, 命令执行
- **Key IDs**: 2433, 2440, 2441
- **Source**:
  - https://github.com/yangyu91/poc-lib/blob/main/by_type/RCE.md
  - https://github.com/yangyu91/poc-lib/blob/main/by_type/命令注入.md

### 蓝凌 (Landray) OA
- **FOFA**: `app="Landray-OA"` / `body="蓝凌OA"` / `app="深圳市蓝凌软件股份有限公司"`
- **Vuln Types**: RCE, JNDI注入
- **Key IDs**: 2047, 2052, 2424, 2427, 5189
- **Source**:
  - https://github.com/yangyu91/poc-lib/blob/main/by_type/RCE.md
  - https://github.com/yangyu91/poc-lib/blob/main/by_type/反序列化.md

### 禅道 (Zentao)
- **FOFA**: `app="易软天创-禅道系统"`
- **Vuln Types**: 认证绕过, RCE
- **Key IDs**: 159, 1936, 1937, 2740, 2742
- **Source**:
  - https://github.com/yangyu91/poc-lib/blob/main/by_type/认证绕过.md
  - https://github.com/yangyu91/poc-lib/blob/main/by_type/RCE.md

---

## 二、安全设备

### 海康威视 (Hikvision)
- **FOFA**: `app="HIKVISION"` / `body="hikvision"` / `title="综合安防管理平台"`
- **Vuln Types**: RCE, Fastjson反序列化, 文件上传
- **Key IDs**: 116, 1692, 1693, 1694, 1695, 1696, 1697, 1698, 1699, 1700, 1701, 1702, 1703, 1704, 1705, 1706, 4680, 4681, 4682, 4683, 4684, 4685, 4686, 4687, 4688
- **Source**:
  - https://github.com/yangyu91/poc-lib/blob/main/by_type/RCE.md
  - https://github.com/yangyu91/poc-lib/blob/main/by_type/反序列化.md
  - https://github.com/yangyu91/poc-lib/blob/main/by_type/文件上传.md

### 深信服 (Sangfor)
- **FOFA**: `app="Sangfor"` / `body="Sangfor"`（NGAF / 行为管理 / SSL VPN 指纹不同，建议 `app="Sangfor" || body="sangfor"`）
- **Vuln Types**: RCE, NGAF
- **Key IDs**: 1721, 1723, 2721, 2726, 2727, 2728, 2729, 4711, 4712, 4713, 4714, 4715, 4716, 4717, 4718, 4719, 4720, 4721, 4722, 4723, 4724, 4725
- **Source**:
  - https://github.com/yangyu91/poc-lib/blob/main/by_type/RCE.md

### 锐捷 (Ruijie)
- **FOFA**: `app="Ruijie"` / `body="锐捷"` / `title="Ruijie"`
- **Vuln Types**: RCE, 文件上传, 信息泄露
- **Key IDs**: 2187, 2188, 2189, 2190, 2191, 2192, 2193, 2194, 2195, 2196, 2197, 2198, 2199, 2200, 2201, 2202, 2203, 2204, 5426, 5427, 5428, 5429, 5430, 5431, 5432, 5433, 5434, 5435, 5436, 5437, 5438, 5439, 5440, 5441, 5442, 5443, 5444, 5445, 5446, 5447, 5448, 5449, 5450, 5451
- **Source**:
  - https://github.com/yangyu91/poc-lib/blob/main/by_type/RCE.md
  - https://github.com/yangyu91/poc-lib/blob/main/by_type/文件上传.md
  - https://github.com/yangyu91/poc-lib/blob/main/by_type/信息泄露.md

### 天融信 (Topsec)
- **FOFA**: `app="Topsec"` / `body="天融信"` / `title="天融信"`
- **Vuln Types**: RCE, 文件读取
- **Key IDs**: 75, 1439, 1440, 4215, 4216, 4217, 4218, 4219
- **Source**:
  - https://github.com/yangyu91/poc-lib/blob/main/by_type/RCE.md
  - https://github.com/yangyu91/poc-lib/blob/main/by_type/文件读取.md

### 契约锁
- **FOFA**: `app="契约锁"` / `body="契约锁"` / `title="契约锁"`
- **Vuln Types**: RCE
- **Key IDs**: 1448, 1449, 1450, 4237, 4238, 4239
- **Source**:
  - https://github.com/yangyu91/poc-lib/blob/main/by_type/RCE.md

---

## 三、网络设备

### D-Link NAS
- **FOFA**: `app="D-Link"` / `body="D-Link"` / `title="D-Link"`
- **Vuln Types**: RCE
- **Key IDs**: 14, 15, 16, 892, 893
- **Source**:
  - https://github.com/yangyu91/poc-lib/blob/main/by_type/RCE.md

### TOTOLINK
- **FOFA**: `app="TOTOLINK"` / `body="TOTOLINK"`
- **Vuln Types**: RCE
- **Key IDs**: 2096, 2098
- **Source**:
  - https://github.com/yangyu91/poc-lib/blob/main/by_type/RCE.md

### TP-LINK
- **FOFA**: `app="TP-LINK"` / `body="TP-LINK"`
- **Vuln Types**: RCE
- **Key IDs**: 2099, 3191, 3192, 3193
- **Source**:
  - https://github.com/yangyu91/poc-lib/blob/main/by_type/RCE.md

### 碧海威 L7
- **FOFA**: `app="碧海威科技-L7云路由"`
- **Vuln Types**: 命令注入, RCE
- **Key IDs**: 158, 1933, 3266, 5005, 5006, 5007, 5008
- **Source**:
  - https://github.com/yangyu91/poc-lib/blob/main/by_type/命令注入.md
  - https://github.com/yangyu91/poc-lib/blob/main/by_type/RCE.md

### 瑞斯康达 (RaiseCom)
- **FOFA**: `app="RaiseCom"` / `body="瑞斯康达"`
- **Vuln Types**: RCE
- **Key IDs**: 123, 124, 1063, 1754, 4792
- **Source**:
  - https://github.com/yangyu91/poc-lib/blob/main/by_type/RCE.md

---

## 四、开源 / 国际产品

### Apache OFBiz
- **FOFA**: `app="Apache_OFBiz"`
- **Vuln Types**: RCE, SSRF
- **Key IDs**: 2, 3, 4, 5, 839, 841, 842, 843, 844, 845, 846, 847, 848, 849, 850, 851, 852, 853, 2992, 2993, 2994, 2995, 2996, 2997, 2998
- **Source**:
  - https://github.com/yangyu91/poc-lib/blob/main/by_type/RCE.md
  - https://github.com/yangyu91/poc-lib/blob/main/by_type/SSRF.md

### Apache Solr
- **FOFA**: `app="APACHE-Solr"`
- **Vuln Types**: 文件读取, 认证绕过, RCE, SSRF
- **Key IDs**: 6, 7, 2816, 2817, 2818, 2819, 2820, 2821, 2822, 2823, 2824, 2825
- **Source**:
  - https://github.com/yangyu91/poc-lib/blob/main/by_type/文件读取.md
  - https://github.com/yangyu91/poc-lib/blob/main/by_type/认证绕过.md
  - https://github.com/yangyu91/poc-lib/blob/main/by_type/RCE.md
  - https://github.com/yangyu91/poc-lib/blob/main/by_type/SSRF.md

### Apache Struts2
- **FOFA**: `app="Struts2"` / `body="Struts"`（S2-001 ~ S2-067 系列）
- **Vuln Types**: RCE（S2-001 至 S2-067）
- **Key IDs**: 2826, 2827, 2828, 2829, 2830, 2831, 2832, 2833, 2834, 2835, 2836, 2837, 2838, 2839, 2840, 2841, 2842, 2843, 2844
- **Source**:
  - https://github.com/yangyu91/poc-lib/blob/main/by_type/RCE.md

### Apache ActiveMQ
- **FOFA**: `app="APACHE-ActiveMQ"`
- **Vuln Types**: RCE
- **Key IDs**: 836, 845, 2785, 2786, 3323
- **Source**:
  - https://github.com/yangyu91/poc-lib/blob/main/by_type/RCE.md

### WebLogic
- **FOFA**: `app="Weblogic"` / `body="WebLogic"` / `title="Oracle WebLogic Server"`
- **Vuln Types**: RCE, 反序列化
- **Key IDs**: 1103, 1104, 2909, 2910, 2911, 2912, 2913, 2914, 2915, 2916, 2917, 2918
- **Source**:
  - https://github.com/yangyu91/poc-lib/blob/main/by_type/RCE.md
  - https://github.com/yangyu91/poc-lib/blob/main/by_type/反序列化.md

### Spring Framework
- **FOFA**: `app="Spring"` / `body="Whitelabel Error Page"`（SpEL 注入、Data Binding）
- **Vuln Types**: RCE（SpEL, Data Binding）
- **Key IDs**: 3023, 3024, 3025, 3026, 3027, 3028, 3029, 3030, 3031, 3032, 3033
- **Source**:
  - https://github.com/yangyu91/poc-lib/blob/main/by_type/RCE.md

### ThinkPHP
- **FOFA**: `app="ThinkPHP"` / `body="ThinkPHP"`
- **Vuln Types**: RCE
- **Key IDs**: 3035, 3036, 3037, 3038, 3039
- **Source**:
  - https://github.com/yangyu91/poc-lib/blob/main/by_type/RCE.md

### Fastjson
- **FOFA**: `body="fastjson"` / `header="fastjson"`（无直接 app 指纹，建议用响应特征）
- **Vuln Types**: RCE, 反序列化
- **Key IDs**: 3009, 3010
- **Source**:
  - https://github.com/yangyu91/poc-lib/blob/main/by_type/RCE.md
  - https://github.com/yangyu91/poc-lib/blob/main/by_type/反序列化.md

### WordPress
- **FOFA**: `app="WordPress"` / `body="wp-content"`
- **Vuln Types**: RCE, SQL注入, XSS
- **Key IDs**: 38, 39, 40, 41, 2310, 2311, 2312, 2313, 2314, 2315, 2316, 2317, 2318, 2319
- **Source**:
  - https://github.com/yangyu91/poc-lib/blob/main/by_type/RCE.md
  - https://github.com/yangyu91/poc-lib/blob/main/by_type/SQL注入.md
  - https://github.com/yangyu91/poc-lib/blob/main/by_type/XSS.md

---

## 五、CMS 系统

### DedeCMS
- **FOFA**: `app="DedeCMS"` / `body="DedeCMS"`
- **Vuln Types**: RCE
- **Key IDs**: 1156, 1157, 2255, 2256, 2257
- **Source**:
  - https://github.com/yangyu91/poc-lib/blob/main/by_type/RCE.md

### PbootCMS
- **FOFA**: `app="PbootCMS"` / `body="PbootCMS"`
- **Vuln Types**: RCE
- **Key IDs**: 1047, 2293
- **Source**:
  - https://github.com/yangyu91/poc-lib/blob/main/by_type/RCE.md

### Drupal
- **FOFA**: `app="Drupal"` / `body="Drupal"` / `header="Drupal"`
- **Vuln Types**: RCE
- **Key IDs**: 2265, 2266, 2267, 2268, 2269
- **Source**:
  - https://github.com/yangyu91/poc-lib/blob/main/by_type/RCE.md

---

## 附录 A: ID 范围速查表

> 按产品快速定位 ID 区间，用于 INDEX.md 二次检索。

| 产品 | ID 范围 | 漏洞类型 |
|------|---------|----------|
| 用友 (UFIDA) | 128–156, 2394–2399, 4935 | RCE / SQL注入 / 反序列化 / XXE / 文件读取 |
| 泛微 (Weaver) | 104–112, 1624–1656, 2364, 2381, 4553 | RCE / SQL注入 / 文件读取 / SSRF |
| 致远 (Seeyon) | 169–172, 2014, 2027, 2417, 5142 | RCE / SQL注入 / 信息泄露 / 文件上传 |
| 金和 (Jinhe) | 184, 5334 | XXE / SQL注入 |
| 通达 (Tongda) | 2433, 2440, 2441 | RCE / 文件删除 / 命令执行 |
| 蓝凌 (Landray) | 2047, 2052, 2424, 2427, 5189 | RCE / JNDI注入 |
| 禅道 (Zentao) | 159, 1936, 1937, 2740, 2742 | 认证绕过 / RCE |
| 海康威视 (Hikvision) | 116, 1692–1706, 4680–4688 | RCE / 反序列化 / 文件上传 |
| 深信服 (Sangfor) | 1721, 1723, 2721, 2726–2729, 4711–4725 | RCE / NGAF |
| 锐捷 (Ruijie) | 2187–2204, 5426–5451 | RCE / 文件上传 / 信息泄露 |
| 天融信 (Topsec) | 75, 1439, 1440, 4215–4219 | RCE / 文件读取 |
| 契约锁 | 1448–1450, 4237–4239 | RCE |
| D-Link NAS | 14–16, 892–893 | RCE |
| TOTOLINK | 2096, 2098 | RCE |
| TP-LINK | 2099, 3191–3193 | RCE |
| 碧海威 L7 | 158, 1933, 3266, 5005–5008 | 命令注入 / RCE |
| 瑞斯康达 (RaiseCom) | 123, 124, 1063, 1754, 4792 | RCE |
| Apache OFBiz | 2–5, 839, 841–853, 2992–2998 | RCE / SSRF |
| Apache Solr | 6, 7, 2816–2825 | 文件读取 / 认证绕过 / RCE / SSRF |
| Apache Struts2 | 2826–2844 | RCE (S2-001 ~ S2-067) |
| Apache ActiveMQ | 836, 845, 2785, 2786, 3323 | RCE |
| WebLogic | 1103, 1104, 2909–2918 | RCE / 反序列化 |
| Spring Framework | 3023–3033 | RCE (SpEL / Data Binding) |
| ThinkPHP | 3035–3039 | RCE |
| Fastjson | 3009, 3010 | RCE / 反序列化 |
| WordPress | 38–41, 2310–2319 | RCE / SQL注入 / XSS |
| DedeCMS | 1156, 1157, 2255–2257 | RCE |
| PbootCMS | 1047, 2293 | RCE |
| Drupal | 2265–2269 | RCE |

---

## 附录 B: 漏洞优先级（按利用价值排序）

定位到产品后，按以下优先级选择 POC（摘自 SKILL.md 思维框架）:

| 优先级 | 类型 | 特征 |
|--------|------|------|
| P0 | RCE | 直接获取 shell，最高价值 |
| P0 | 反序列化 | Java 链，常为未授权 RCE |
| P1 | SQL注入 | 数据提取，潜在 RCE |
| P1 | 文件上传 | Webshell 部署 |
| P1 | 命令注入 | 直接 OS 命令执行 |
| P2 | 文件读取 | 配置 / 凭据窃取 |
| P2 | 认证绕过 | 无凭据访问 |
| P3 | 未授权访问 / 信息泄露 / SSRF / 弱口令 | 辅助利用 |
| P4 | XXE / SSTI / XSS / LDAP注入 | 条件利用 |

> **常见攻击链**: 认证绕过 → SQL注入（提凭据）→ 文件上传（Webshell）→ RCE；或 信息泄露 → SSRF（内网）→ 内部服务 RCE；或 反序列化 → 直接 RCE。
