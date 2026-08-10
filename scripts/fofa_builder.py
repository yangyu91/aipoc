#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
FOFA Query Builder
==================

从多种输入（产品名 / 页面标题 / 正文 / favicon URL / 响应头哈希 / IP / 域名 / 端口）
构造 FOFA 查询语句，并支持输出 Hunter (鹰图) 与 Quake 语法。

内置从 poc-lib (yangyu91/poc-lib) 提取的产品→FOFA 映射数据库，可按产品名
模糊匹配已知指纹。

仅限已授权的安全研究、漏洞复现与测试使用。

依赖:
    pip install mmh3 requests

用法示例:
    # 按产品名查询（命中内置映射）
    python fofa_builder.py --product "Apache OFBiz"

    # 组合多个信号
    python fofa_builder.py --title "后台" --body "login" --port 8080 --combine "&&"

    # 计算 favicon 哈希并直接生成 icon_hash 查询
    python fofa_builder.py --icon-url http://target/favicon.ico

    # 输出 Hunter 语法
    python fofa_builder.py --product 海康威视 --engine hunter

    # 输出 Quake 语法
    python fofa_builder.py --product "Apache Solr" --engine quake

    # 模糊查找内置映射
    python fofa_builder.py --lookup OA
"""

import argparse
import base64
import codecs
import sys

# mmh3 与 requests 为可选依赖，缺失时降级处理
try:
    import mmh3
except ImportError:
    mmh3 = None

try:
    import requests
except ImportError:
    requests = None


# ---------------------------------------------------------------------------
# 已知产品 → FOFA 映射数据库（从 poc-lib 提取）
# ---------------------------------------------------------------------------
# 说明: 这些映射来自 yangyu91/poc-lib 中各 POC 条目记录的 FOFA 指纹。
# 部分产品无统一 app 指纹，改用 body/title 等响应特征。检索时 lookup_product
# 会对键做包含匹配（忽略大小写），因此可用 "OA"、"Apache"、"用友" 等模糊词。
KNOWN_FOFA = {
    # --- Apache ---
    "Apache OFBiz": 'app="Apache_OFBiz"',
    "Apache Solr": 'app="APACHE-Solr"',
    "Apache Struts2": 'app="Struts2"',
    "Apache ActiveMQ": 'app="APACHE-ActiveMQ"',
    "Apache Tomcat": 'app="Apache-Tomcat"',
    "Apache HTTPD": 'app="Apache-httpd"',
    "Apache Shiro": 'app="Shiro"',
    "Apache Dubbo": 'app="Apache-Dubbo"',
    "Apache SkyWalking": 'app="Apache-SkyWalking"',
    "Apache APISIX": 'app="APISIX"',
    "Apache DolphinScheduler": 'app="Apache-DolphinScheduler"',
    "Apache Airflow": 'app="Apache-Airflow"',

    # --- 国产 OA / ERP ---
    "用友NC": 'app="用友-UFIDA-NC"',
    "用友 U8": 'app="用友-UFIDA-U8"',
    "用友畅捷通T+": 'app="畅捷通-T+"',
    "用友": 'app="用友-UFIDA-NC"',
    "泛微 E-Cology": 'app="Weaver-OA"',
    "泛微 E-Office": 'app="泛微-协同办公标准版E-Office"',
    "泛微云桥e-Bridge": 'app="泛微-云桥e-Bridge"',
    "泛微": 'app="Weaver-OA"',
    "致远OA": 'app="致远A8"',
    "致远": 'app="致远A8"',
    "金和OA": 'app="金和网络-金和OA"',
    "通达OA": 'app="通达OA"',
    "蓝凌OA": 'app="Landray-OA"',
    "禅道": 'app="易软天创-禅道系统"',
    "万户OA": 'app="Wanhu-OA"',
    "华天动力OA": 'app="华天动力OA"',

    # --- 安全设备 ---
    "海康威视": 'app="HIKVISION"',
    "深信服": 'app="Sangfor"',
    "深信服 NGAF": 'app="Sangfor-下一代防火墙"',
    "锐捷": 'app="Ruijie"',
    "天融信": 'app="Topsec"',
    "契约锁": 'app="契约锁"',
    "深信服 SSL VPN": 'app="Sangfor-SSL-VPN"',
    "奇安信网神": 'app="奇安信"',
    "绿盟": 'app="NSFOCUS"',
    "安恒": 'app="安恒信息"',
    "华为防火墙": 'app="Huawei-Firewall"',
    "山石网科": 'app="Hillstone"',

    # --- 网络设备 ---
    "D-Link": 'app="D-Link"',
    "TOTOLINK": 'app="TOTOLINK"',
    "TP-LINK": 'app="TP-LINK"',
    "碧海威L7": 'app="碧海威科技-L7云路由"',
    "瑞斯康达": 'app="RaiseCom"',
    "飞塔 FortiGate": 'app="Fortinet"',
    "Cisco": 'app="CISCO"',
    "华为路由器": 'app="Huawei-Router"',
    "Mikrotik": 'app="Mikrotik"',
    "Juniper": 'app="Juniper"',

    # --- 国际中间件 / 框架 ---
    "WebLogic": 'app="Weblogic"',
    "Spring Framework": 'app="Spring"',
    "Spring Boot": 'app="Spring-Boot"',
    "ThinkPHP": 'app="ThinkPHP"',
    "Fastjson": 'body="fastjson"',
    "Shiro": 'app="Shiro"',
    "Nacos": 'app="Nacos"',

    # --- CMS ---
    "WordPress": 'app="WordPress"',
    "DedeCMS": 'app="DedeCMS"',
    "PbootCMS": 'app="PbootCMS"',
    "Drupal": 'app="Drupal"',
    "Discuz": 'app="Discuz!"',
    "Joomla": 'app="Joomla"',
    "帝国CMS": 'app="帝国CMS"',
    "PHPCMS": 'app="PHPCMS"',
    "Typecho": 'app="Typecho"',

    # --- 国产业务系统 ---
    "HertzBeat": 'app="HertzBeat-实时监控系统"',
    "ArcGIS": 'app="esri-ArcGIS"',
    "JeecgBoot": 'app="JeecgBoot"',
    "Confluence": 'app="Confluence"',
    "Jira": 'app="Jira"',
    "GitLab": 'app="GitLab"',
    "Jenkins": 'app="Jenkins"',
    "Grafana": 'app="Grafana"',
    "Zabbix": 'app="Zabbix"',
    "Nacos配置中心": 'app="Nacos"',
    "XXL-Job": 'app="XXL-JOB"',
    "Solr": 'app="APACHE-Solr"',

    # --- 国产常见 ---
    "网御星云": 'app="网御星云"',
    "WVP-GB28181": 'app="WVP-GB28181"',
    "网动统一通信": 'app="网动统一通信平台"',
    "JEECG": 'app="JeecgBoot"',
    "帆软报表": 'app="FineReport"',
    "FineReport": 'app="FineReport"',
    "润乾报表": 'app="润乾报表"',
    "Atlassian": 'app="Atlassian"',
    "Metabase": 'app="Metabase"',
    "SonarQube": 'app="SonarQube"',
    "Nexus": 'app="Nexus-Repository"',
    "Harbor": 'app="Harbor"',
    "MinIO": 'app="MinIO"',
    "SeaTunnel": 'app="Apache-SeaTunnel"',
}


# ---------------------------------------------------------------------------
# 引擎语法翻译表
# ---------------------------------------------------------------------------
# FOFA / Hunter / Quake 三引擎的字段名映射与组合连接符。
ENGINE_SCHEMA = {
    "fofa": {
        "product": 'app="{v}"',      # product 会先经 lookup_product 解析为完整查询
        "title": 'title="{v}"',
        "body": 'body="{v}"',
        "icon_hash": 'icon_hash="{v}"',
        "header_hash": 'header_hash="{v}"',
        "domain": 'domain="{v}"',
        "ip": 'ip="{v}"',
        "port": 'port="{v}"',
        "header": 'header="{v}"',
        "combine": " && ",
        "combine_or": " || ",
        "base_url": "https://fofa.info/result?qbase64=",
    },
    "hunter": {
        "product": 'app.name="{v}"',
        "title": 'web.title="{v}"',
        "body": 'web.body="{v}"',
        "icon_hash": 'web.icon="{v}"',
        "header_hash": 'header="{v}"',
        "domain": 'domain="{v}"',
        "ip": 'ip="{v}"',
        "port": 'port="{v}"',
        "header": 'header="{v}"',
        "combine": " && ",
        "combine_or": " || ",
        "base_url": "https://hunter.qianxin.com/list?search=",
    },
    "quake": {
        "product": 'app:"{v}"',
        "title": 'title:"{v}"',
        "body": 'body:"{v}"',
        "icon_hash": 'favicon:"{v}"',
        "header_hash": 'header:"{v}"',
        "domain": 'domain:"{v}"',
        "ip": 'ip:"{v}"',
        "port": 'port:"{v}"',
        "header": 'header:"{v}"',
        "combine": " AND ",
        "combine_or": " OR ",
        "base_url": "https://quake.360.net/quake/#/searchResult?query=",
    },
}


# ---------------------------------------------------------------------------
# 核心函数
# ---------------------------------------------------------------------------
def lookup_product(name):
    """在内置 KNOWN_FOFA 映射中模糊匹配产品名。

    匹配策略:
      1. 精确匹配（忽略大小写与首尾空格）→ 返回单个映射
      2. 键包含查询词 或 查询词包含键 → 返回所有命中
      3. 无命中 → 返回 None

    返回:
        - 单命中: str (FOFA 查询片段)
        - 多命中: list[tuple[str, str]]  [(产品名, 查询片段), ...]
        - 无命中: None
    """
    if not name:
        return None

    key = name.strip()
    key_lower = key.lower()

    # 1) 精确匹配
    for prod, query in KNOWN_FOFA.items():
        if prod.lower() == key_lower:
            return query

    # 2) 包含匹配
    matches = []
    for prod, query in KNOWN_FOFA.items():
        prod_lower = prod.lower()
        if key_lower in prod_lower or prod_lower in key_lower:
            matches.append((prod, query))

    if not matches:
        return None
    if len(matches) == 1:
        return matches[0][1]
    return matches


def calc_favicon_hash(url, timeout=10):
    """计算 favicon 的 FOFA icon_hash（mmh3 哈希）。

    FOFA icon_hash 计算流程:
      1. 下载 favicon 二进制内容
      2. base64 编码
      3. 对 base64 字符串计算 mmh3.hash

    参数:
        url: favicon 的 URL
        timeout: 请求超时秒数

    返回:
        str: icon_hash 数值字符串；依赖缺失或请求失败时返回 None。
    """
    if mmh3 is None:
        print("[!] 缺少依赖 mmh3，请运行: pip install mmh3", file=sys.stderr)
        return None
    if requests is None:
        print("[!] 缺少依赖 requests，请运行: pip install requests", file=sys.stderr)
        return None

    try:
        resp = requests.get(url, timeout=timeout, verify=False,
                            headers={"User-Agent": "Mozilla/5.0"})
        resp.raise_for_status()
    except Exception as exc:
        print(f"[!] 获取 favicon 失败: {exc}", file=sys.stderr)
        return None

    # base64 编码后取 mmh3 哈希（FOFA 标准算法）
    favicon_b64 = codecs.encode(resp.content, "base64")
    icon_hash = mmh3.hash(favicon_b64)
    return str(icon_hash)


def build_query(product=None, title=None, body=None, icon_hash=None,
                header_hash=None, domain=None, ip=None, port=None,
                combine="&&", engine="fofa"):
    """从多种信号构造测绘查询语句。

    参数:
        product:     产品名，先经 lookup_product 解析为已知 FOFA 片段，
                     解析失败则作为 app 值。
        title:       页面标题（title 字段）
        body:        页面正文特征（body 字段）
        icon_hash:   favicon 哈希（icon_hash 字段）
        header_hash: 响应头哈希（header_hash 字段）
        domain:      域名（domain 字段）
        ip:          IP 地址（ip 字段）
        port:        端口（port 字段）
        combine:     组合连接符，"&&" 表示与，"||" 表示或
        engine:      输出引擎语法: "fofa" / "hunter" / "quake"

    返回:
        str: 构造好的查询语句；无任何有效信号时返回空字符串。
    """
    if engine not in ENGINE_SCHEMA:
        raise ValueError(f"不支持的引擎: {engine}（可选: fofa / hunter / quake）")

    schema = ENGINE_SCHEMA[engine]

    # 组合符归一化
    if combine in ("&&", "and", "AND"):
        joiner = schema["combine"]
    elif combine in ("||", "or", "OR"):
        joiner = schema["combine_or"]
    else:
        joiner = combine  # 允许用户自定义分隔符

    parts = []

    # 产品名解析：优先用内置映射
    if product:
        resolved = lookup_product(product)
        if isinstance(resolved, str):
            # 已知映射返回的通常是 FOFA 语法；对 hunter/quake 需转译 app 片段
            parts.append(_translate_resolved(resolved, engine))
        elif isinstance(resolved, list):
            # 多命中：取第一个，并提示
            print(f"[i] 产品名 '{product}' 命中多个映射，使用第一个: "
                  f"{resolved[0][0]}", file=sys.stderr)
            parts.append(_translate_resolved(resolved[0][1], engine))
        else:
            # 未命中映射，直接作为 app 值
            parts.append(schema["product"].format(v=product))

    if title:
        parts.append(schema["title"].format(v=title))
    if body:
        parts.append(schema["body"].format(v=body))
    if icon_hash:
        parts.append(schema["icon_hash"].format(v=icon_hash))
    if header_hash:
        parts.append(schema["header_hash"].format(v=header_hash))
    if domain:
        parts.append(schema["domain"].format(v=domain))
    if ip:
        parts.append(schema["ip"].format(v=ip))
    if port:
        parts.append(schema["port"].format(v=port))

    return joiner.join(parts)


def _translate_resolved(resolved, engine):
    """将 lookup_product 返回的 FOFA 片段翻译到目标引擎语法。

    已知映射返回形如 app="xxx" / body="xxx" / title="xxx" 的 FOFA 片段。
    本函数提取其中的字段名与值，按目标引擎 schema 重新组装。
    """
    if engine == "fofa":
        return resolved

    schema = ENGINE_SCHEMA[engine]
    # 解析 FOFA 字段名与值，如  app="Apache_OFBiz"  ->  ("app", "Apache_OFBiz")
    import re
    m = re.match(r'\s*(\w+)\s*=\s*"([^"]*)"\s*$', resolved)
    if not m:
        # 无法解析（可能是多字段组合），原样返回
        return resolved
    field, value = m.group(1), m.group(2)

    field_map = {
        "app": "product",
        "title": "title",
        "body": "body",
        "icon_hash": "icon_hash",
        "header_hash": "header_hash",
        "domain": "domain",
        "ip": "ip",
        "port": "port",
        "header": "header",
    }
    target_field = field_map.get(field)
    if target_field and target_field in schema:
        return schema[target_field].format(v=value)
    return resolved


# ---------------------------------------------------------------------------
# CLI 接口
# ---------------------------------------------------------------------------
def _build_parser():
    parser = argparse.ArgumentParser(
        description="FOFA / Hunter / Quake 测绘查询构造器（仅限授权安全测试）",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""\
示例:
  %(prog)s --product "Apache OFBiz"
  %(prog)s --product 用友NC --port 8080 --combine "&&"
  %(prog)s --title "后台" --body "login" --combine "&&"
  %(prog)s --icon-url http://target/favicon.ico
  %(prog)s --product 海康威视 --engine hunter
  %(prog)s --product "Apache Solr" --engine quake
  %(prog)s --lookup OA
""",
    )
    parser.add_argument("--product", help="产品名（优先匹配内置 FOFA 映射）")
    parser.add_argument("--title", help="页面标题 (title)")
    parser.add_argument("--body", help="页面正文特征 (body)")
    parser.add_argument("--icon-hash", dest="icon_hash",
                        help="favicon icon_hash 值")
    parser.add_argument("--icon-url", dest="icon_url",
                        help="favicon URL，自动计算 icon_hash（需 mmh3 + requests）")
    parser.add_argument("--header-hash", dest="header_hash",
                        help="响应头哈希 (header_hash)")
    parser.add_argument("--domain", help="域名 (domain)")
    parser.add_argument("--ip", help="IP 地址 (ip)")
    parser.add_argument("--port", help="端口 (port)")
    parser.add_argument("--combine", default="&&",
                        choices=["&&", "||"], help="组合连接符（默认 &&）")
    parser.add_argument("--engine", default="fofa",
                        choices=["fofa", "hunter", "quake"],
                        help="输出引擎语法（默认 fofa）")
    parser.add_argument("--lookup", metavar="KEYWORD",
                        help="模糊查找内置产品→FOFA 映射并退出")
    parser.add_argument("--list", action="store_true",
                        help="列出全部内置产品→FOFA 映射并退出")
    return parser


def main(argv=None):
    parser = _build_parser()
    args = parser.parse_args(argv)

    # --list: 打印全部映射
    if args.list:
        print(f"# 内置产品→FOFA 映射（共 {len(KNOWN_FOFA)} 条）")
        for prod, query in KNOWN_FOFA.items():
            print(f"  {prod:<24} -> {query}")
        return 0

    # --lookup: 模糊查找
    if args.lookup:
        result = lookup_product(args.lookup)
        if result is None:
            print(f"未找到匹配 '{args.lookup}' 的产品映射。")
            print("提示: 使用 --list 查看全部内置映射。")
            return 1
        if isinstance(result, list):
            print(f"找到 {len(result)} 个匹配:")
            for prod, query in result:
                print(f"  {prod:<24} -> {query}")
        else:
            print(f"匹配结果: {result}")
        return 0

    # 若提供 icon-url，先计算 hash
    icon_hash = args.icon_hash
    if args.icon_url:
        calc = calc_favicon_hash(args.icon_url)
        if calc is None:
            print("[!] 无法计算 favicon hash，终止。", file=sys.stderr)
            return 2
        icon_hash = calc
        print(f"[i] favicon icon_hash = {icon_hash}", file=sys.stderr)

    # 至少需要一个信号
    has_signal = any([args.product, args.title, args.body, icon_hash,
                       args.header_hash, args.domain, args.ip, args.port])
    if not has_signal:
        parser.print_help()
        return 1

    query = build_query(
        product=args.product,
        title=args.title,
        body=args.body,
        icon_hash=icon_hash,
        header_hash=args.header_hash,
        domain=args.domain,
        ip=args.ip,
        port=args.port,
        combine=args.combine,
        engine=args.engine,
    )

    print(query)
    return 0


if __name__ == "__main__":
    sys.exit(main())
