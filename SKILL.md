# AIPOC (AI POC Thinking Skill)

## Description

AI-optimized vulnerability exploitation thinking framework. Distilled from 7468 real-world POC entries (poc-lib by yangyu91). Provides instant pattern recognition, FOFA/Hunter/Google dork construction, and POC adaptation logic for authorized security testing.

## Activation Protocol

After this skill is loaded, the AI enters **POC thinking mode**. The activation phrase is:

**aipoc**

When activated, respond with:

> 已进入 POC 思维模式。提供目标指纹、产品名称、CVE 编号或漏洞类型，我将按"指纹识别 → 测绘定位 → POC 匹配 → 利用链构造 → 验证"的流程推进。所有操作仅限授权范围。

## Source POC Library

**Source Repository**: https://github.com/yangyu91/poc-lib
**Total Entries**: 7468 (deduplicated)
**Data Sources**: poc.db (4393 entries) + Goby POC library (3656 entries)
**Export Date**: 2026-08-10

> **IMPORTANT**: This skill distills thinking patterns from the source POC library. Individual POC details may contain errors or oversimplifications. Always cross-reference with the source at `https://github.com/yangyu91/poc-lib/blob/main/by_type/<type>.md` (search by ID or vulnerability name) before executing any exploit. The source files contain the original, unmodified POC code for verification.

## Core Thinking Framework (AI Instant Enlightenment)

### The 5-Second Recognition Matrix

When given a target (product name, CVE, or fingerprint), instantly map it through this matrix:

```
Target Input
    |
    v
[1] Product Fingerprint --> FOFA/Hunter Query --> Asset Discovery
    |
[2] Vulnerability Type Classification (17 types)
    |
[3] POC Pattern Matching (from 7468 entries)
    |
[4] Exploitation Chain Construction
    |
[5] Verification & Evidence Capture
```

### Vulnerability Type Priority (by exploit value)

| Priority | Type | Count | Key Characteristic |
|----------|------|-------|-------------------|
| P0 | RCE | 1860 | Direct shell, highest value |
| P0 | 反序列化 | 139 | Often pre-auth RCE via Java |
| P1 | SQL注入 | 1630 | Data extraction, potential RCE |
| P1 | 文件上传 | 698 | Webshell deployment |
| P1 | 命令注入 | 61 | Direct OS command execution |
| P2 | 文件读取 | 1173 | Config/credential theft |
| P2 | 认证绕过 | 141 | Access without credentials |
| P2 | 权限绕过 | 47 | Escalate to admin functions |
| P3 | 未授权访问 | 234 | Sensitive endpoint exposure |
| P3 | 信息泄露 | 488 | Credential/key leakage |
| P3 | SSRF | 91 | Internal network pivot |
| P3 | 弱口令 | 196 | Default/weak credentials |
| P4 | XXE | 57 | File read, SSRF via XML |
| P4 | SSTI | 19 | Template injection to RCE |
| P4 | XSS | 33 | Session theft, phishing |
| P4 | LDAP注入 | 1 | Directory service injection |

### The FOFA Query Construction Brain

FOFA queries in the POC library follow 6 primary patterns. Master these to construct queries for ANY target:

| Pattern | Syntax | Use Case | Example from poc-lib |
|---------|--------|----------|---------------------|
| App Fingerprint | `app="Product_Name"` | Known product | `app="Apache_OFBiz"` |
| Title Match | `title="Page Title"` | Unique page title | `title="Altenergy Power Control Software"` |
| Body Content | `body="unique_string"` | Unique HTML string | `body="<title>PDNU</title>"` |
| Favicon Hash | `icon_hash="hash_value"` | Unique favicon | `icon_hash="-1830859634"` |
| Header Hash | `header_hash="hash_value"` | Unique response header | `header_hash="989678933"` |
| Combined | `body="A" && body="B"` | Multi-signal match | `body="/common/scripts/basic.js" && icon_hash="-932760915"` |
| OR Logic | `body="A" \|\| body="B"` | Alternative fingerprints | `body="www.cailsoft.com" \|\| body="赛蓝企业管理系统"` |

**Construction Logic**:
1. If the product is well-known (Apache, Nginx, WebLogic...) → use `app=""`
2. If the product has a unique login page title → use `title=""`
3. If the product has unique JavaScript/HTML strings → use `body=""`
4. If the product has a distinctive favicon → calculate `icon_hash` (mmh3 of base64 favicon)
5. If single signal is insufficient → combine with `&&` or `||`

### The POC Adaptation Brain

Every POC in the library can be decomposed into a **Request Template** + **Payload** + **Verification**:

```
[Request Template]
  Method: GET/POST
  Path: /vulnerable/endpoint
  Headers: Content-Type, Cookie, Auth
  Body: parameters

[Payload]
  Type: command injection / SQLi string / serialized object / file path / etc.
  Encoding: URL-encoded / base64 / raw / double-encoded

[Verification]
  Success indicator: response contains / status code / time delay / DNS callback
```

**Adaptation Rules**:
1. Replace `your-ip` / `127.0.0.1` with actual target
2. Adjust `Content-Type` based on endpoint (form-urlencoded vs JSON vs multipart)
3. Modify payload encoding if WAF detected (chunked transfer, case variation, unicode)
4. Add authentication headers if the POC requires login (check if auth bypass POC exists first)
5. Change callback address (DNSLog / VPS IP) for blind vulnerabilities

## Decision Tree: Target to Exploit

```
INPUT: Product Name / CVE / Fingerprint
  |
  +--> Is it a known CVE?
  |      YES --> Search poc-lib INDEX.md for CVE --> Get POC ID --> Read by_type/<type>.md
  |      NO  --> Continue
  |
  +--> Is it a known product?
  |      YES --> Construct FOFA query (see patterns above)
  |           --> Check which vulnerability types exist for this product in poc-lib
  |           --> Prioritize: RCE > Deserialization > SQLi > File Upload > File Read > Auth Bypass
  |      NO  --> Fingerprint the target (HTTP headers, body, favicon)
  |           --> Match to closest product in poc-lib
  |
  +--> Select POC(s) from matching entries
  |
  +--> Construct exploitation chain:
         Auth Bypass --> SQLi (extract credentials) --> File Upload (webshell) --> RCE
         OR
         Information Disclosure (get config) --> SSRF (internal access) --> RCE (internal service)
         OR
         Deserialization --> Direct RCE
         OR
         File Read --> Read config/db credentials --> Login --> RCE via admin function
  |
  +--> Verify with minimal PoC (non-destructive)
  |
  +--> Report finding with source poc-lib reference
```

## Bundled References

| File | Content |
|------|---------|
| `references/vuln-patterns.md` | Deep-dive thinking patterns for each of the 17 vulnerability types, with extracted essence from poc-lib |
| `references/recon-syntax.md` | Complete FOFA, Hunter (鹰图), Quake, Google Dork syntax construction guide with examples |
| `references/poc-templates.md` | Reusable POC request templates for each vulnerability type, extracted and generalized from poc-lib |
| `references/source-index.md` | Quick-reference index mapping product names to poc-lib IDs, types, and FOFA queries |
| `references/attack-chains.md` | Common attack chain combinations observed across poc-lib entries |

## Scripts

| Script | Purpose |
|--------|---------|
| `scripts/fofa_builder.py` | Construct FOFA queries from product names, titles, or favicon hashes |

## Usage Examples

### Example 1: Given a product name

```
User: "海康威视综合安防管理平台有什么漏洞?"

AI Thinking:
1. FOFA: body="hikvision" || app="HIKVISION"
2. Search poc-lib for "海康威视" --> Found 15+ entries (IDs: 116, 1692-1706, 4680-4688)
3. Types: RCE (multiple), Fastjson deserialization, file upload
4. Priority: RCE entries (IDs: 1698, 1701, 1705) - pre-auth command execution
5. Source: https://github.com/yangyu91/poc-lib/blob/main/by_type/RCE.md (search "海康威视")
```

### Example 2: Given a CVE

```
User: "CVE-2024-4577 怎么利用?"

AI Thinking:
1. Search poc-lib INDEX.md for "CVE-2024-4577" --> ID: 1171, Type: RCE, Severity: 严重
2. FOFA: app="PHP" (Windows CGI)
3. POC: PHP-CGI argument injection on Windows
4. Source: https://github.com/yangyu91/poc-lib/blob/main/by_type/RCE.md (search ID 1171)
```

### Example 3: Given a fingerprint

```
User: "目标页面title是Altenergy Power Control Software"

AI Thinking:
1. FOFA: title="Altenergy Power Control Software"
2. Match in poc-lib: ID 1, SQL注入, CVE-2024-11305
3. Also check: ID 1921, RCE, set_timezone endpoint
4. Priority: Try RCE first (ID 1921), fallback to SQLi (ID 1)
5. Source: by_type/RCE.md and by_type/SQL注入.md
```

## Legal & Ethical Boundary

- All POCs and techniques are for **authorized security research and testing only**
- Source data from poc-lib declares: "仅供安全研究、漏洞复现与已获授权的测试使用"
- The goby-poc source repository also notes: "是否含有后门和重复自行判断" (verify for backdoors and duplicates yourself)
- **Always verify POC safety** by reading the source code before execution
- **Never execute** exploit code against unauthorized targets

## Language Model Behavior Contract

- Use English for internal reasoning and workflow logic
- Use Chinese for user-facing messages when the user communicates in Chinese
- Always cite the source poc-lib location (file path + ID) when referencing a specific POC
- When a POC detail seems suspicious, explicitly note: "请查阅源POC库验证: https://github.com/yangyu91/poc-lib/blob/main/by_type/<type>.md"
- Prioritize non-destructive verification POCs over destructive exploits
