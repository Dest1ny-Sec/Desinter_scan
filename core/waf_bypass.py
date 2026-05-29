"""
WAF/CDN 绕过增强模块
- DNS 历史记录查询（找 CDN 前的源 IP）
- 证书透明度源 IP 发现
"""
import re
from core.utils import log, resolve_a


# 免费 DNS 历史 API
DNS_HISTORY_SOURCES = [
    # SecurityTrails 免费 API（无需 key 的基础查询）
    {
        "name": "securitytrails_dns",
        "url": "https://securitytrails.com/domain/{domain}/history/a",
        "extract": r'(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})',
        "note": "免费额度有限，解析 HTML 页面"
    },
    # ViewDNS.info
    {
        "name": "viewdns_history",
        "url": "https://viewdns.info/iphistory/?domain={domain}",
        "extract": r'(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})',
        "note": "免费"
    },
]


def get_dns_history(http_get, domain: str) -> list[str]:
    """查询域名的 DNS 历史记录，返回历史 IP 列表"""
    all_ips: set[str] = set()
    current_ips = set(resolve_a(domain))

    for source in DNS_HISTORY_SOURCES:
        url = source["url"].format(domain=domain)
        try:
            resp = http_get(
                url,
                headers={"User-Agent": "Mozilla/5.0 (compatible; InfoGather/1.0)"}
            )
            if resp and resp.status_code == 200:
                matches = re.findall(source["extract"], resp.text)
                for ip in matches:
                    # 过滤 CDN IP 和当前 IP
                    if ip not in current_ips and not _is_known_cdn_ip(ip):
                        all_ips.add(ip)
                if matches:
                    log(f"  [DNS历史] {source['name']}: {len(matches)} 条记录")
        except Exception:
            pass

    return list(all_ips)


def _is_known_cdn_ip(ip: str) -> bool:
    """简易 CDN IP 判断（通过已知 CDN 段）"""
    # 常见的 CDN/CSP 网段前缀
    cdn_prefixes = [
        "173.245.", "173.244.", "141.101.", "190.93.",  # Cloudflare
        "13.32.", "13.33.", "13.224.", "13.225.", "13.226.", "13.227.",  # CloudFront
        "104.16.", "104.17.", "104.18.", "104.19.", "104.20.", "104.21.",  # Cloudflare
        "104.22.", "104.23.", "104.24.", "104.25.", "104.26.", "104.27.",
        "151.139.",  # StackPath
        "192.229.",  # EdgeCast
        "23.227.",  # Shopify CDN
        "205.185.",  # BunnyCDN
        "112.20.", "112.25.", "111.13.", "117.27.", "117.34.",  # 中国移动 CDN
        "119.188.", "122.143.", "123.129.", "124.95.",  # 中国联通 CDN
        "116.140.", "116.153.", "122.228.", "123.6.",  # 网宿 CDN
    ]
    return any(ip.startswith(p) for p in cdn_prefixes)


# crt.sh 证书透明度查询 — 用于发现 CDN 后的源 IP
def get_cert_ips(http_get, domain: str) -> list[str]:
    """通过 crt.sh 查询 SSL 证书历史，提取 IP 地址"""
    ips: set[str] = set()
    try:
        url = f"https://crt.sh/?q=%25.{domain}&output=json"
        resp = http_get(url, timeout=30)
        if resp and resp.status_code == 200:
            data = resp.json()
            for entry in data[:500]:
                name_value = entry.get("name_value", "")
                for item in name_value.split("\n"):
                    item = item.strip()
                    if re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', item):
                        ips.add(item)
            log(f"  [crt.sh] 证书中发现 {len(ips)} 个 IP")
    except Exception:
        pass
    return list(ips)


def get_san_domains(http_get, domain: str) -> list[str]:
    """通过 crt.sh 查询 SSL 证书 SAN 字段中的域名（含内部/预发域名）"""
    domains: set[str] = set()
    try:
        url = f"https://crt.sh/?q=%25.{domain}&output=json"
        resp = http_get(url, timeout=30)
        if resp and resp.status_code == 200:
            data = resp.json()
            for entry in data[:500]:
                name_value = entry.get("name_value", "")
                for item in name_value.split("\n"):
                    item = item.strip().lower()
                    # 过滤掉通配符和纯 IP
                    if item.startswith("*."):
                        domains.add(item[2:])
                    elif re.match(r'^[a-z0-9][a-z0-9.-]{1,255}$', item) and "." in item:
                        domains.add(item)
            log(f"  [crt.sh] 证书中发现 {len(domains)} 个 SAN 域名")
    except Exception:
        pass
    return list(domains)
