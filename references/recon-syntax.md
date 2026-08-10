# 资产测绘语法构造指南 (Recon Syntax Construction Guide)

> 本指南为 AIPOC 技能的资产发现参考文件。涵盖 FOFA、Hunter(鹰图)、Quake、Google Dork 四大测绘平台的完整语法参考，帮助 AI 在 5 秒内为目标构造有效的资产发现查询。所有语法示例均提取自 poc-lib (https://github.com/yangyu91/poc-lib) 真实 POC 条目。

---

## 目录

1. [FOFA 语法 (fofa.info)](#1-fofa-语法-fofainfo)
2. [Hunter 鹰图语法 (hunter.qianxin.com)](#2-hunter-鹰图语法-hunterqianxincom)
3. [Quake 语法 (quake.360.net)](#3-quake-语法-quake360net)
4. [Google Dork 语法](#4-google-dork-语法)
5. [Favicon Hash 计算方法](#5-favicon-hash-计算方法)
6. [FOFA 查询构造决策树](#6-fofa-查询构造决策树)
7. [跨平台查询翻译表](#7-跨平台查询翻译表)
8. [实战速查表](#8-实战速查表)

---

## 1. FOFA 语法 (fofa.info)

FOFA 是白帽汇推出的网络空间测绘搜索引擎，是 poc-lib 中使用频率最高的测绘平台。POC 库中 90% 以上的资产定位查询使用 FOFA 语法。

### 1.1 完整语法参考

| 语法字段 | 含义 | 示例 | poc-lib 来源 |
|----------|------|------|-------------|
| `app="Product"` | 应用指纹匹配 | `app="Apache_OFBiz"` | Apache OFBiz RCE |
| `app="Product"` | 应用指纹匹配 | `app="APACHE-Solr"` | Apache Solr RCE |
| `app="Product"` | 应用指纹匹配 | `app="用友-UFIDA-NC"` | 用友 NC 系列 |
| `title="text"` | 页面标题匹配 | `title="Altenergy Power Control Software"` | SQL注入 (ID 1, CVE-2024-11305) |
| `body="text"` | HTML body 内容匹配 | `body="<title>PDNU</title>"` | CyberPower SQL注入 |
| `icon_hash="hash"` | Favicon MMH3 哈希 | `icon_hash="-1830859634"` | 世邦通信文件上传 |
| `header_hash="hash"` | HTTP 响应头哈希 | `header_hash="989678933"` | 通用指纹识别 |
| `header="text"` | HTTP 响应头内容 | `header="Server: nginx"` | 通用服务识别 |
| `domain="example.com"` | 域名搜索 | `domain="example.com"` | 子域名资产收集 |
| `host="example.com"` | 主机搜索 | `host="example.com"` | 主机资产定位 |
| `ip="1.2.3.4"` | IP 地址搜索 | `ip="1.2.3.4"` | 单目标定位 |
| `port="8080"` | 端口搜索 | `port="8080"` | 特定端口资产 |
| `protocol="https"` | 协议类型 | `protocol="https"` | HTTPS 资产 |
| `server="nginx"` | Server 响应头 | `server="nginx"` | Web 服务器识别 |
| `cert="text"` | 证书内容 | `cert="example.com"` | SSL 证书搜索 |
| `status_code="200"` | HTTP 状态码 | `status_code="200"` | 存活资产过滤 |
| `region="Beijing"` | 地理区域 | `region="Beijing"` | 区域资产定位 |
| `city="Shanghai"` | 城市 | `city="Shanghai"` | 城市级定位 |
| `country="CN"` | 国家代码 | `country="CN"` | 国家级过滤 |
| `asn="AS12345"` | ASN 号 | `asn="AS4134"` | 网段归属定位 |
| `os="Windows"` | 操作系统 | `os="Windows"` | 系统识别 |
| `banner="text"` | 服务 Banner | `banner="SSH-2.0"` | 服务指纹 |
| `type="service"` | 资产类型 | `type="service"` | 服务型资产 |
| `ip_type="v4"` | IP 版本 | `ip_type="v6"` | IPv6 资产 |
| `after="YYYY-MM-DD"` | 时间过滤(之后) | `after="2024-01-01"` | 新发现资产 |
| `before="YYYY-MM-DD"` | 时间过滤(之前) | `before="2024-01-01"` | 历史资产 |
| `cidr="1.2.3.0/24"` | CIDR 网段 | `cidr="192.168.1.0/24"` | 网段扫描 |

### 1.2 逻辑运算符

| 运算符 | 含义 | 示例 |
|--------|------|------|
| `&&` | 逻辑与 (AND) | `app="Apache" && port="8080"` |
| `\|\|` | 逻辑或 (OR) | `body="A" \|\| body="B"` |
| `!=` | 不等于 (NOT) | `app="Apache" != port="443"` |
| `*` | 模糊匹配通配符 | `title="*管理*"` |
| `=` | 完全匹配 | `app="nginx"` |
| `~=` | 正则匹配 | `title~="admin.*panel"` |

### 1.3 poc-lib 真实查询示例

以下查询均直接提取自 poc-lib 真实 POC 条目，可直接用于资产发现:

#### 示例 1: 单一 app 指纹 (最常用)

```
app="Apache_OFBiz"
```
- **用途**: 定位 Apache OFBiz 实例 (用于 RCE 漏洞)
- **POC 来源**: Apache OFBiz RCE 系列
- **POC URL**: https://github.com/yangyu91/poc-lib/blob/main/by_type/RCE.md

#### 示例 2: 页面标题匹配

```
title="Altenergy Power Control Software"
```
- **用途**: 定位 Altenergy Power 控制软件 (用于 SQL 注入)
- **POC 来源**: ID 1, CVE-2024-11305, SQL注入
- **POC URL**: https://github.com/yangyu91/poc-lib/blob/main/by_type/SQL注入.md

#### 示例 3: Body 内容匹配

```
body="<title>PDNU</title>"
```
- **用途**: 定位 CyberPower 设备 (用于 SQL 注入)
- **POC 来源**: CyberPower SQL注入
- **POC URL**: https://github.com/yangyu91/poc-lib/blob/main/by_type/SQL注入.md

#### 示例 4: Favicon 哈希

```
icon_hash="-1830859634"
```
- **用途**: 定位世邦通信设备 (用于文件上传)
- **POC 来源**: 世邦通信文件上传
- **POC URL**: https://github.com/yangyu91/poc-lib/blob/main/by_type/文件上传.md

#### 示例 5: 多信号组合 (body + icon_hash)

```
body="/common/scripts/basic.js" && icon_hash="-932760915"
```
- **用途**: 精确定位美特 CRM 系统 (用于反序列化)
- **POC 来源**: 美特CRM 反序列化
- **POC URL**: https://github.com/yangyu91/poc-lib/blob/main/by_type/反序列化.md
- **说明**: 当单一信号不够独特时，组合多个信号提高精度

#### 示例 6: OR 逻辑 (多指纹)

```
body="www.cailsoft.com" || body="赛蓝企业管理系统"
```
- **用途**: 定位赛蓝企业管理系统 (用于认证绕过)
- **POC 来源**: 赛蓝 认证绕过
- **POC URL**: https://github.com/yangyu91/poc-lib/blob/main/by_type/认证绕过.md
- **说明**: 同一产品可能有多个特征字符串，用 OR 覆盖所有变体

#### 示例 7: Header 哈希

```
header_hash="989678933"
```
- **用途**: 通过 HTTP 响应头哈希定位特定应用
- **POC 来源**: 通用指纹识别

#### 示例 8: 复合查询 (app + port)

```
app="APACHE-Solr" && port="8983"
```
- **用途**: 定位 Solr 默认端口实例
- **POC 来源**: Apache Solr RCE

### 1.4 FOFA 查询高级技巧

#### 时间范围过滤

```
# 查找2024年新发现的Apache资产
app="Apache" && after="2024-01-01"

# 查找最近更新的特定应用
app="WebLogic" && after="2024-06-01"
```

#### 排除干扰结果

```
# 排除特定端口
app="Apache_OFBiz" && port="8080" != status_code="404"

# 排除特定国家
app="Apache" != country="US"
```

#### 网段定位

```
# 搜索整个C段
cidr="192.168.1.0/24"

# 搜索特定IP的所有端口
ip="1.2.3.4"
```

---

## 2. Hunter 鹰图语法 (hunter.qianxin.com)

Hunter (鹰图) 是奇安信推出的网络空间测绘平台，语法与 FOFA 类似但字段前缀不同。

### 2.1 完整语法参考

| 语法字段 | 含义 | 示例 |
|----------|------|------|
| `web.title="text"` | 页面标题搜索 | `web.title="管理后台"` |
| `web.body="text"` | 页面 body 内容 | `web.body="login"` |
| `web.icon="hash"` | Favicon 哈希 | `web.icon="-1830859634"` |
| `domain="example.com"` | 域名搜索 | `domain="example.com"` |
| `ip="1.2.3.4"` | IP 地址 | `ip="1.2.3.4"` |
| `app.name="Product"` | 应用名称 | `app.name="Apache"` |
| `app.product="Product"` | 产品名称 | `app.product="OFBiz"` |
| `port="8080"` | 端口 | `port="8080"` |
| `protocol="http"` | 协议 | `protocol="http"` |
| `country="China"` | 国家 | `country="China"` |
| `icp="备案号"` | ICP 备案号 | `icp="京ICP备12345号"` |
| `service="http"` | 服务类型 | `service="http"` |
| `os="Windows"` | 操作系统 | `os="Windows"` |
| `server="nginx"` | Server 头 | `server="nginx"` |
| `banner="text"` | 服务 Banner | `banner="SSH-2.0"` |
| `status_code="200"` | HTTP 状态码 | `status_code="200"` |
| `city="Beijing"` | 城市 | `city="Beijing"` |
| `asn="AS12345"` | ASN 号 | `asn="AS4134"` |
| `cidr="1.2.3.0/24"` | CIDR 网段 | `cidr="192.168.1.0/24"` |

### 2.2 逻辑运算符

| 运算符 | 含义 | 示例 |
|--------|------|------|
| `AND` | 逻辑与 | `web.title="admin" AND port="8080"` |
| `OR` | 逻辑或 | `app.name="Apache" OR app.name="nginx"` |
| `NOT` | 逻辑非 | `app.name="Apache" NOT port="443"` |

> **注意**: Hunter 使用大写 `AND`/`OR`/`NOT`，而 FOFA 使用 `&&`/`||`/`!=`。

### 2.3 Hunter 查询示例

```
# 定位Apache OFBiz (对应FOFA的 app="Apache_OFBiz")
app.name="Apache" AND app.product="OFBiz"

# 定位Altenergy Power (对应FOFA的 title="Altenergy Power Control Software")
web.title="Altenergy Power Control Software"

# 定位世邦通信 (对应FOFA的 icon_hash="-1830859634")
web.icon="-1830859634"

# 定位赛蓝系统 (对应FOFA的 body="www.cailsoft.com" || body="赛蓝企业管理系统")
web.body="www.cailsoft.com" OR web.body="赛蓝企业管理系统"

# 通过ICP备案号定位企业资产
icp="京ICP备12345号"
```

### 2.4 Hunter 独有功能

- **ICP 备案号搜索**: 这是 Hunter 的特色功能，可以通过企业备案号快速定位该企业的所有 web 资产
- **app.name + app.product 二级分类**: 比单一 `app` 更精细
- **web.icon**: 对应 FOFA 的 `icon_hash`，使用相同的 MMH3 算法

---

## 3. Quake 语法 (quake.360.net)

Quake 是 360 推出的网络空间测绘系统，语法使用冒号 `:` 分隔字段和值。

### 3.1 完整语法参考

| 语法字段 | 含义 | 示例 |
|----------|------|------|
| `title:"text"` | 页面标题 | `title:"管理后台"` |
| `app:"Product"` | 应用名称 | `app:"Apache-OFBiz"` |
| `service:"http"` | 服务类型 | `service:"http"` |
| `country:"China"` | 国家 | `country:"China"` |
| `ip:"1.2.3.4"` | IP 地址 | `ip:"1.2.3.4"` |
| `port:"8080"` | 端口 | `port:"8080"` |
| `domain:"example.com"` | 域名 | `domain:"example.com"` |
| `hostname:"host"` | 主机名 | `hostname:"example.com"` |
| `header:"text"` | HTTP 头 | `header:"Server: nginx"` |
| `body:"text"` | Body 内容 | `body:"login"` |
| `cert:"text"` | 证书内容 | `cert:"example.com"` |
| `city:"Beijing"` | 城市 | `city:"Beijing"` |
| `asn:"AS12345"` | ASN 号 | `asn:"AS4134"` |
| `os:"Windows"` | 操作系统 | `os:"Windows"` |
| `response:"text"` | 完整响应 | `response:"HTTP/1.1 200"` |
| `favicon:"hash"` | Favicon 哈希 | `favicon:"-1830859634"` |
| `catalog:"web"` | 资产分类 | `catalog:"web"` |

### 3.2 逻辑运算符

| 运算符 | 含义 | 示例 |
|--------|------|------|
| `AND` | 逻辑与 | `app:"Apache" AND port:"8080"` |
| `OR` | 逻辑或 | `title:"admin" OR title:"管理"` |
| `NOT` | 逻辑非 | `app:"nginx" NOT port:"443"` |

### 3.3 Quake 查询示例

```
# 定位Apache OFBiz (对应FOFA的 app="Apache_OFBiz")
app:"Apache-OFBiz"

# 定位Altenergy Power (对应FOFA的 title="Altenergy Power Control Software")
title:"Altenergy Power Control Software"

# 定位世邦通信 (对应FOFA的 icon_hash="-1830859634")
favicon:"-1830859634"

# 定位赛蓝系统 (对应FOFA的 body="www.cailsoft.com" || body="赛蓝企业管理系统")
body:"www.cailsoft.com" OR body:"赛蓝企业管理系统"

# 搜索中国区特定应用资产
app:"Apache" AND country:"China"
```

---

## 4. Google Dork 语法

Google Dork (Google Hacking) 是利用 Google 搜索引擎的高级搜索语法来发现敏感信息、漏洞页面和暴露资产的技术。

### 4.1 完整语法参考

| 语法 | 含义 | 示例 |
|------|------|------|
| `site:example.com` | 限制搜索域名 | `site:example.com` |
| `inurl:keyword` | URL 中包含关键词 | `inurl:admin` |
| `intitle:keyword` | 标题中包含关键词 | `intitle:"管理后台"` |
| `intext:keyword` | 正文中包含关键词 | `intext:"password"` |
| `filetype:ext` | 文件扩展名 | `filetype:sql` |
| `ext:ext` | 文件扩展名 (同 filetype) | `ext:bak` |
| `cache:url` | Google 缓存版本 | `cache:example.com` |
| `link:url` | 指向该 URL 的链接 | `link:example.com` |
| `related:url` | 相似网站 | `related:example.com` |
| `info:url` | 网站信息 | `info:example.com` |
| `allinurl:kw1 kw2` | URL 中包含多个关键词 | `allinurl:admin login` |
| `allintitle:kw1 kw2` | 标题中包含多个关键词 | `allintitle:index of` |
| `allintext:kw1 kw2` | 正文中包含多个关键词 | `allintext:username password` |
| `define:word` | 词语定义 | `define:sql` |
| `numrange:1-100` | 数字范围 | `numrange:1-100` |

### 4.2 逻辑运算符

| 运算符 | 含义 | 示例 |
|--------|------|------|
| `AND` 或空格 | 逻辑与 (默认) | `admin login` |
| `OR` 或 `\|` | 逻辑或 | `admin OR login` |
| `-` | 排除关键词 | `admin -site:google.com` |
| `+` | 强制包含关键词 | `+admin` |
| `""` | 精确匹配短语 | `"admin panel"` |
| `()` | 分组 | `(admin OR login) site:example.com` |
| `*` | 通配符 | `"admin * panel"` |
| `..` | 数字范围 | `2023..2024` |

### 4.3 常见安全 Dork 集合

#### 4.3.1 后台与管理页面发现

```
# 查找管理页面
site:target.com inurl:admin
site:target.com inurl:adminlogin
site:target.com inurl:administrator
site:target.com intitle:"admin login"
site:target.com intitle:"管理后台"
site:target.com inurl:login
site:target.com inurl:wp-admin
site:target.com inurl:phpmyadmin
```

#### 4.3.2 敏感文件发现

```
# 查找SQL文件
site:target.com filetype:sql
site:target.com filetype:bak
site:target.com filetype:old
site:target.com filetype:backup
site:target.com filetype:env
site:target.com filetype:log
site:target.com filetype:conf
site:target.com filetype:config
site:target.com filetype:ini
site:target.com filetype:xml
```

#### 4.3.3 目录遍历

```
# 查找目录列表
site:target.com intitle:"index of"
site:target.com intitle:"index of" "parent directory"
site:target.com intitle:"index of" "backup"
site:target.com intitle:"index of" "admin"
```

#### 4.3.4 版本控制暴露

```
# Git仓库暴露
site:target.com inurl:.git
site:target.com inurl:.git/config
site:target.com inurl:.svn
site:target.com inurl:.svn/entries
site:target.com inurl:.hg
```

#### 4.3.5 错误信息泄露

```
# SQL错误信息
site:target.com intext:"sql syntax near"
site:target.com intext:"syntax error" "mysql"
site:target.com intext:"Warning: mysql"
site:target.com intext:"PostgreSQL query failed"
site:target.com intext:"Microsoft OLE DB Provider for SQL Server"

# PHP错误信息
site:target.com intext:"Warning: include"
site:target.com intext:"Fatal error"
site:target.com intext:"Parse error"
```

#### 4.3.6 密码与凭证泄露

```
# 密码文件
site:target.com filetype:txt intext:"password"
site:target.com filetype:xls intext:"password"
site:target.com filetype:doc intext:"password"
site:target.com intext:"username" intext:"password"
site:target.com filetype:env "DB_PASSWORD"
site:target.com filetype:properties "password"
```

#### 4.3.7 敏感信息暴露

```
# API密钥
site:target.com intext:"api_key"
site:target.com intext:"access_key"
site:target.com intext:"aws_secret"
site:target.com intext:"private_key"

# 配置文件
site:target.com filetype:xml "connectionString"
site:target.com filetype:conf "password"
site:target.com inurl:web.config
site:target.com inurl:application.properties
```

#### 4.3.8 登录页面发现

```
# 各类登录页面
site:target.com inurl:login
site:target.com inurl:signin
site:target.com inurl:account/login
site:target.com inurl:user/login
site:target.com inurl:auth
site:target.com intitle:"login"
site:target.com intitle:"sign in"
```

#### 4.3.9 文件上传页面

```
# 文件上传功能
site:target.com inurl:upload
site:target.com inurl:fileupload
site:target.com intext:"file upload"
site:target.com intext:"选择文件"
```

#### 4.3.10 框架指纹识别

```
# 常见框架
site:target.com intext:"powered by WordPress"
site:target.com intext:"powered by Drupal"
site:target.com inurl:"wp-content"
site:target.com inurl:"/sites/default/"
site:target.com intext:"Joomla"
site:target.com inurl:"/administrator/index.php"
```

---

## 5. Favicon Hash 计算方法

Favicon hash (图标哈希) 是利用网站 favicon.ico 图标的 MMH3 (MurmurHash3) 哈希值来唯一标识一个 web 应用的技术。FOFA 的 `icon_hash` 字段和 Hunter 的 `web.icon` 字段都使用此方法。

### 5.1 计算原理

```
favicon.ico (二进制)
    |
    v  Base64 编码
Base64 字符串
    |
    v  MMH3 哈希
整数哈希值 (如 -1830859634)
```

### 5.2 Python 计算脚本

```python
import mmh3
import requests
import codecs

# 方法1: 从URL直接获取并计算
def calculate_favicon_hash(url):
    """
    计算网站 favicon 的 MMH3 哈希值
    :param url: 目标网站URL (如 http://target.com)
    :return: favicon hash 值
    """
    # 确保 URL 以 /favicon.ico 结尾
    if not url.endswith('/favicon.ico'):
        favicon_url = url.rstrip('/') + '/favicon.ico'
    else:
        favicon_url = url

    # 获取 favicon 内容
    response = requests.get(favicon_url, timeout=10, verify=False)
    
    # Base64 编码
    favicon_base64 = codecs.encode(response.content, 'base64')
    
    # 计算 MMH3 哈希
    hash_value = mmh3.hash(favicon_base64)
    
    return hash_value

# 使用示例
hash = calculate_favicon_hash('http://target.com')
print(f'icon_hash="{hash}"')
# 输出: icon_hash="-1830859634"
```

### 5.3 从本地文件计算

```python
import mmh3
import codecs

def calculate_favicon_hash_from_file(file_path):
    """
    从本地 favicon 文件计算哈希值
    :param file_path: 本地 favicon.ico 文件路径
    :return: favicon hash 值
    """
    with open(file_path, 'rb') as f:
        favicon_content = f.read()
    
    favicon_base64 = codecs.encode(favicon_content, 'base64')
    hash_value = mmh3.hash(favicon_base64)
    
    return hash_value

# 使用示例
hash = calculate_favicon_hash_from_file('/path/to/favicon.ico')
print(f'icon_hash="{hash}"')
```

### 5.4 依赖安装

```bash
pip install mmh3 requests
```

### 5.5 使用场景

| 场景 | 说明 |
|------|------|
| 产品指纹唯一 | 很多产品使用自定义 favicon，比 title/body 更稳定 |
| 绕过 CDN | favicon 通常不会被 CDN 缓存修改 |
| 精确定位 | 配合 body 一起使用可达到极高精度 |
| poc-lib 实例 | `icon_hash="-1830859634"` (世邦通信), `icon_hash="-932760915"` (美特CRM) |

### 5.6 快速命令行计算 (一行)

```bash
# 使用 curl + python 一行计算
python3 -c "import mmh3,codecs,requests; print(mmh3.hash(codecs.encode(requests.get('http://target.com/favicon.ico', verify=False).content, 'base64')))"

# 或使用 fofa 官方提供的方式
curl -sL http://target.com/favicon.ico | python3 -c "import sys,mmh3,codecs; print(mmh3.hash(codecs.encode(sys.stdin.buffer.read(),'base64')))"
```

---

## 6. FOFA 查询构造决策树

当给定一个目标时，按以下决策树选择最优的 FOFA 查询模式:

```
INPUT: 目标信息 (产品名 / CVE / 指纹 / URL)
  |
  +--> 目标是知名产品? (Apache, Nginx, WebLogic, 用友, 通达...)
  |      |
  |      YES --> 使用 app="Product_Name"
  |      |        示例: app="Apache_OFBiz"
  |      |        示例: app="用友-UFIDA-NC"
  |      |
  |      |     --> 产品有子版本区分?
  |      |        YES --> 组合 app + port 或 app + title
  |      |        示例: app="APACHE-Solr" && port="8983"
  |      |
  |      NO --> 继续
  |
  +--> 目标有独特的页面标题? (登录页、管理后台标题)
  |      |
  |      YES --> 使用 title="Page Title"
  |      |        示例: title="Altenergy Power Control Software"
  |      |
  |      |     --> 标题不够独特?
  |      |        YES --> 组合 title + body 或 title + port
  |      |        示例: title="管理后台" && port="8080"
  |      |
  |      NO --> 继续
  |
  +--> 目标有独特的 HTML 字符串? (JS路径、特定div、版权信息)
  |      |
  |      YES --> 使用 body="unique_string"
  |      |        示例: body="<title>PDNU</title>"
  |      |        示例: body="/common/scripts/basic.js"
  |      |
  |      |     --> 单一body不够?
  |      |        YES --> 组合 body + body 或 body + icon_hash
  |      |        示例: body="/common/scripts/basic.js" && icon_hash="-932760915"
  |      |
  |      NO --> 继续
  |
  +--> 目标有独特的 favicon?
  |      |
  |      YES --> 计算并使用 icon_hash="hash_value"
  |      |        示例: icon_hash="-1830859634"
  |      |        (使用第5节的方法计算哈希)
  |      |
  |      NO --> 继续
  |
  +--> 目标有独特的 HTTP 响应头?
  |      |
  |      YES --> 使用 header="text" 或 header_hash="hash"
  |      |        示例: header_hash="989678933"
  |      |
  |      NO --> 继续
  |
  +--> 产品有多个变体名称?
  |      |
  |      YES --> 使用 OR 逻辑覆盖所有变体
  |      |        示例: body="www.cailsoft.com" || body="赛蓝企业管理系统"
  |      |
  |      NO --> 使用通用指纹组合
  |               示例: server="nginx" && port="8080" && body="特定字符串"
  |
  +--> 最终查询输出
```

### 6.1 查询构造优先级

| 优先级 | 模式 | 精度 | 适用场景 |
|--------|------|------|----------|
| 1 | `app=""` | 高 | 知名产品，FOFA 已收录指纹 |
| 2 | `icon_hash=""` | 高 | 产品有独特 favicon |
| 3 | `header_hash=""` | 高 | 产品有独特响应头 |
| 4 | `title=""` | 中高 | 产品有独特页面标题 |
| 5 | `body=""` (独特字符串) | 中 | 产品有独特 HTML 内容 |
| 6 | 组合查询 (&&) | 极高 | 单一信号不足时 |
| 7 | OR 查询 (\|\|) | 中 | 覆盖产品多变体 |
| 8 | `header=""` + `port=""` | 低 | 通用服务识别 |

### 6.2 查询精度优化原则

1. **独特性优先**: 选择目标最独特的特征作为查询条件
2. **多信号组合**: 单一信号精度不足时，用 `&&` 组合多个信号
3. **变体覆盖**: 同一产品有多个特征时，用 `||` 覆盖所有变体
4. **排除噪声**: 用 `!=` 排除干扰结果 (如排除 404 页面)
5. **范围控制**: 用 `port`/`region`/`country` 限定搜索范围

---

## 7. 跨平台查询翻译表

以下表格展示如何将同一搜索意图在不同测绘平台间翻译:

### 7.1 基础字段翻译

| 搜索意图 | FOFA | Hunter (鹰图) | Quake | Google |
|----------|------|---------------|-------|--------|
| 页面标题 | `title="text"` | `web.title="text"` | `title:"text"` | `intitle:text` |
| 页面内容 | `body="text"` | `web.body="text"` | `body:"text"` | `intext:text` |
| URL 内容 | `body="text"` | `web.body="text"` | `body:"text"` | `inurl:text` |
| 应用名 | `app="Product"` | `app.name="Product"` | `app:"Product"` | - |
| Favicon | `icon_hash="hash"` | `web.icon="hash"` | `favicon:"hash"` | - |
| 响应头 | `header="text"` | - | `header:"text"` | - |
| 响应头哈希 | `header_hash="hash"` | - | - | - |
| 域名 | `domain="example.com"` | `domain="example.com"` | `domain:"example.com"` | `site:example.com` |
| IP | `ip="1.2.3.4"` | `ip="1.2.3.4"` | `ip:"1.2.3.4"` | - |
| 端口 | `port="8080"` | `port="8080"` | `port:"8080"` | - |
| 协议 | `protocol="https"` | `protocol="http"` | `service:"http"` | - |
| 国家 | `country="CN"` | `country="China"` | `country:"China"` | - |
| Server头 | `server="nginx"` | - | - | - |
| 证书 | `cert="text"` | - | `cert:"text"` | - |
| 状态码 | `status_code="200"` | `status_code="200"` | - | - |
| 操作系统 | `os="Windows"` | `os="Windows"` | `os:"Windows"` | - |
| ASN | `asn="AS12345"` | `asn="AS12345"` | `asn:"AS12345"` | - |
| CIDR | `cidr="1.2.3.0/24"` | `cidr="1.2.3.0/24"` | - | - |
| ICP备案 | - | `icp="备案号"` | - | - |
| 文件类型 | - | - | - | `filetype:ext` |
| 缓存 | - | - | - | `cache:url` |

### 7.2 逻辑运算符翻译

| 操作 | FOFA | Hunter (鹰图) | Quake | Google |
|------|------|---------------|-------|--------|
| 与 (AND) | `&&` | `AND` | `AND` | 空格 或 `AND` |
| 或 (OR) | `\|\|` | `OR` | `OR` | `OR` 或 `\|` |
| 非 (NOT) | `!=` | `NOT` | `NOT` | `-` |
| 精确匹配 | `="text"` | `="text"` | `:"text"` | `"text"` |

### 7.3 实战查询翻译示例

#### 示例 1: 查找 Apache OFBiz 资产

| 平台 | 查询 |
|------|------|
| FOFA | `app="Apache_OFBiz"` |
| Hunter | `app.name="Apache" AND app.product="OFBiz"` |
| Quake | `app:"Apache-OFBiz"` |
| Google | `intitle:"OFBiz" site:target.com` |

#### 示例 2: 查找 Altenergy Power Control 资产

| 平台 | 查询 |
|------|------|
| FOFA | `title="Altenergy Power Control Software"` |
| Hunter | `web.title="Altenergy Power Control Software"` |
| Quake | `title:"Altenergy Power Control Software"` |
| Google | `intitle:"Altenergy Power Control Software"` |

#### 示例 3: 查找世邦通信设备 (通过 favicon)

| 平台 | 查询 |
|------|------|
| FOFA | `icon_hash="-1830859634"` |
| Hunter | `web.icon="-1830859634"` |
| Quake | `favicon:"-1830859634"` |
| Google | (不支持 favicon hash) |

#### 示例 4: 查找赛蓝企业管理系统 (多指纹)

| 平台 | 查询 |
|------|------|
| FOFA | `body="www.cailsoft.com" \|\| body="赛蓝企业管理系统"` |
| Hunter | `web.body="www.cailsoft.com" OR web.body="赛蓝企业管理系统"` |
| Quake | `body:"www.cailsoft.com" OR body:"赛蓝企业管理系统"` |
| Google | `intext:"www.cailsoft.com" OR intext:"赛蓝企业管理系统"` |

#### 示例 5: 查找美特CRM (组合指纹)

| 平台 | 查询 |
|------|------|
| FOFA | `body="/common/scripts/basic.js" && icon_hash="-932760915"` |
| Hunter | `web.body="/common/scripts/basic.js" AND web.icon="-932760915"` |
| Quake | `body:"/common/scripts/basic.js" AND favicon:"-932760915"` |
| Google | `intext:"/common/scripts/basic.js"` |

#### 示例 6: 查找特定域名的后台页面

| 平台 | 查询 |
|------|------|
| FOFA | `domain="target.com" && body="admin"` |
| Hunter | `domain="target.com" AND web.body="admin"` |
| Quake | `domain:"target.com" AND body:"admin"` |
| Google | `site:target.com inurl:admin` |

---

## 8. 实战速查表

### 8.1 按漏洞类型的测绘查询模式

| 漏洞类型 | 推荐查询模式 | 示例 |
|----------|-------------|------|
| RCE | `app=""` 定位产品 | `app="Apache_OFBiz"` |
| SQL注入 | `title=""` 或 `body=""` | `title="Altenergy Power Control Software"` |
| 文件上传 | `icon_hash=""` 或 `body=""` | `icon_hash="-1830859634"` |
| 反序列化 | 组合 `body && icon_hash` | `body="/common/scripts/basic.js" && icon_hash="-932760915"` |
| 认证绕过 | `body=""` OR 多指纹 | `body="www.cailsoft.com" \|\| body="赛蓝企业管理系统"` |
| 文件读取 | `app=""` 定位产品 | `app="用友-UFIDA-NC"` |
| SSRF | `app=""` 定位产品 | `app="XXL-JOB"` |
| 弱口令 | `title=""` 定位登录页 | `title="HertzBeat"` |
| 未授权访问 | `app=""` 定位产品 | `app="明源云"` |

### 8.2 测绘平台选择建议

| 场景 | 推荐平台 | 原因 |
|------|----------|------|
| 通用资产发现 | FOFA | 数据量大，语法丰富 |
| 国内企业资产 | Hunter | ICP 备案搜索，国内数据全 |
| 精确服务识别 | Quake | 服务分类细致 |
| 敏感信息搜索 | Google | filetypes, intext 等独特语法 |
| Favicon 识别 | FOFA | icon_hash 语法成熟 |
| 备案号定位 | Hunter | 独有 icp 字段 |
| 免费使用 | Google | 无需付费 |

### 8.3 查询构造检查清单

构造测绘查询时，依次检查以下要点:

- [ ] 目标产品是否在 FOFA app 库中? (优先使用 `app=""`)
- [ ] 目标是否有独特的页面标题? (使用 `title=""`)
- [ ] 目标是否有独特的 HTML 字符串? (使用 `body=""`)
- [ ] 目标是否有独特的 favicon? (计算并使用 `icon_hash=""`)
- [ ] 单一信号是否足够精确? (不足则用 `&&` 组合)
- [ ] 产品是否有多个名称变体? (用 `||` 覆盖)
- [ ] 是否需要限定地理范围? (添加 `country`/`region`)
- [ ] 是否需要限定端口? (添加 `port=""`)
- [ ] 是否需要排除干扰? (添加 `!=` 排除条件)
- [ ] 是否已在其他平台验证? (使用跨平台翻译表验证)

---

## 参考来源

- **poc-lib**: https://github.com/yangyu91/poc-lib
  - RCE 类型: https://github.com/yangyu91/poc-lib/blob/main/by_type/RCE.md
  - SQL注入类型: https://github.com/yangyu91/poc-lib/blob/main/by_type/SQL注入.md
  - 文件上传类型: https://github.com/yangyu91/poc-lib/blob/main/by_type/文件上传.md
  - 反序列化类型: https://github.com/yangyu91/poc-lib/blob/main/by_type/反序列化.md
  - 认证绕过类型: https://github.com/yangyu91/poc-lib/blob/main/by_type/认证绕过.md
- **FOFA 官方**: https://fofa.info (语法参考: https://fofa.info/api/basis_pages/111)
- **Hunter 鹰图官方**: https://hunter.qianxin.com
- **Quake 官方**: https://quake.360.net
- **Google 高级搜索**: https://www.google.com/advanced_search

---

> **声明**: 本指南仅供授权安全研究和测试使用。所有测绘查询和资产发现操作必须在授权范围内进行。
