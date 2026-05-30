"""
③ CDN 检测 + IP 解析 + CDN 绕过增强版
新增：DNS 历史查询 → 发现 CDN 前的源站 IP
新增：证书透明度日志 → 发现隐藏在 SSL 证书中的 IP
新增：CNAME 接管检测 → 发现可被接管的云服务 CNAME
"""
import hashlib
import mmh3
import codecs
import re
from collections import defaultdict
from collectors.base import BaseCollector
from core.utils import (
    resolve_a, resolve_cname, reverse_ip, is_cdn_ip,
    normalize_domain, ip_to_cidr, log
)
from core.waf_bypass import get_dns_history, get_cert_ips, get_san_domains


class CdnIpCollector(BaseCollector):
    def run_impl(self) -> str:
        domains = self.db.get_asset_values("domain")
        if not domains:
            domains = self.db.get_asset_values("subdomain")
        if not domains:
            domains = [self.target]

        ip_to_domains: dict[str, list[str]] = defaultdict(list)
        direct_ips: set[str] = set()
        cdn_ips: set[str] = set()
        cidrs: set[str] = set()
        bypass_ips: set[str] = set()  # 通过 CDN 绕过发现的源 IP
        new_assets = 0
        favicon_found = 0
        takeover_count = 0

        for domain in domains[:500]:
            if self.is_domain_dead(domain):
                continue
            domain = normalize_domain(domain)
            ips = resolve_a(domain)
            cname = resolve_cname(domain)
            cdn = is_cdn_ip("", cname)

            for ip in ips:
                if cdn:
                    cdn_ips.add(ip)
                    tag = "ip_cdn"
                else:
                    direct_ips.add(ip)
                    tag = "ip"
                ip_to_domains[ip].append(domain)
                if self.save(tag, ip, {"domains": domain, "cname": cname or ""}):
                    new_assets += 1

            # 检测云服务 CNAME + 接管风险
            if cname:
                cloud_sigs = ["amazonaws.com", "cloudfront.net", "azurewebsites.net",
                              "azureedge.net", "googleapis.com", "appspot.com",
                              "aliyuncs.com", "myqcloud.com", "herokuapp.com",
                              "vercel.app", "netlify.app", "github.io"]
                for sig in cloud_sigs:
                    if sig in cname:
                        self.save("cloud_hint", cname, {"from_domain": domain, "type": "cname_cloud"})
                        break

                # CNAME 接管检测
                takeover_result = self._check_takeover(domain, cname)
                if takeover_result:
                    self.save("vulnerable", cname, {
                        "type": "cname_takeover",
                        "domain": domain,
                        "cname": cname,
                        "service": takeover_result["service"],
                        "evidence": takeover_result["evidence"][:200],
                    })
                    self._alerts.append({
                        "asset": cname[:120],
                        "type": "vulnerable",
                        "severity": "critical",
                        "description": f"CNAME 接管风险: {domain} → {cname} ({takeover_result['service']})",
                        "agent": self.agent_name,
                    })
                    takeover_count += 1

            # C段
            for ip in ips:
                cidrs.add(ip_to_cidr(ip, 24))

        # C段保存
        for cidr in cidrs:
            self.save("cidr", cidr, {"source": "calculated"})
            new_assets += 1

        # IP 反查
        for ip in list(direct_ips)[:50]:
            rev = reverse_ip(ip)
            if rev:
                self.save("domain", rev, {"ptr": rev, "ip": ip})
                new_assets += 1

        # === CDN 绕过：DNS 历史查询 ===
        # 对于有 CDN 的域名，查询历史 DNS 记录找到 CDN 前的源 IP
        cdn_domains = [d for d in domains[:20] if self._has_cdn_ip(d)]
        if not cdn_domains:
            # 取前几个域名试试
            cdn_domains = domains[:10]

        for domain in cdn_domains:
            domain = normalize_domain(domain)
            hist_ips = get_dns_history(self.http_get, domain)
            for ip in hist_ips:
                if ip not in direct_ips and ip not in cdn_ips:
                    bypass_ips.add(ip)
                    self.save("ip", ip, {"domains": domain, "source": "dns_history", "bypass": "cdn"})
                    new_assets += 1

            # 证书透明度查询 — IP
            cert_ips = get_cert_ips(self.http_get, domain)
            for ip in cert_ips:
                if ip not in direct_ips and ip not in cdn_ips and ip not in bypass_ips:
                    bypass_ips.add(ip)
                    self.save("ip", ip, {"domains": domain, "source": "cert_transparency", "bypass": "cdn"})
                    new_assets += 1

            # 证书透明度查询 — SAN 域名（内部域名、预发布域名等）
            san_domains = get_san_domains(self.http_get, domain)
            for san in san_domains:
                if san not in domains and self.target in san:
                    self.save("domain", san, {"source": "cert_san", "from_domain": domain})
                    new_assets += 1

        # === Favicon Hash CDN 绕过 ===
        for domain in domains[:30]:
            fh = self._get_favicon_hash(domain)
            if fh:
                self.save("favicon_hash", f"{domain}:{fh}", {
                    "domain": domain,
                    "hash": fh,
                    "shodan_dork": f"http.favicon.hash:{fh}",
                    "censys_dork": f"services.http.response.favicon.md5_hash:{fh}",
                    "note": "在 Shodan/Censys 搜索此 hash 可找到同一 favicon 的真实 IP"
                })
                favicon_found += 1

        return (f"{len(direct_ips)} 真实IP, {len(cdn_ips)} CDN IP, "
                f"{len(bypass_ips)} CDN绕过源IP, {takeover_count} CNAME接管, "
                f"{len(cidrs)} C段, {favicon_found} favicon哈希, 新增 {new_assets}")

    CNAME_TAKEOVER_SERVICES = {
        "amazonaws.com": {
            "service": "AWS S3/CloudFront",
            "error_patterns": ["NoSuchBucket", "The specified bucket does not exist", "AllAccessDisabled"],
        },
        "cloudfront.net": {
            "service": "CloudFront",
            "error_patterns": ["Bad request", "The request could not be satisfied"],
        },
        "azurewebsites.net": {
            "service": "Azure Web App",
            "error_patterns": ["404 Web Site not found", "This site is currently not available"],
        },
        "azureedge.net": {
            "service": "Azure CDN",
            "error_patterns": ["404 Not Found"],
        },
        "herokuapp.com": {
            "service": "Heroku",
            "error_patterns": ["No such app", "There's nothing here"],
        },
        "github.io": {
            "service": "GitHub Pages",
            "error_patterns": ["There isn't a GitHub Pages site here", "404"],
        },
        "netlify.app": {
            "service": "Netlify",
            "error_patterns": ["Not Found"],
        },
        "vercel.app": {
            "service": "Vercel",
            "error_patterns": ["404: NOT_FOUND", "DEPLOYMENT_NOT_FOUND"],
        },
        "surge.sh": {
            "service": "Surge.sh",
            "error_patterns": ["project not found", "domain does not exist"],
        },
        "bitbucket.io": {
            "service": "Bitbucket Pages",
            "error_patterns": ["Repository not found", "404"],
        },
        "myshopify.com": {
            "service": "Shopify",
            "error_patterns": ["Sorry, this shop is currently unavailable"],
        },
        "zendesk.com": {
            "service": "Zendesk",
            "error_patterns": ["Help Center Closed", "Oops, this help center no longer exists"],
        },
        "cloudapp.net": {
            "service": "Azure CloudApp",
            "error_patterns": ["404 Not Found"],
        },
        "aliyuncs.com": {
            "service": "Aliyun OSS",
            "error_patterns": ["NoSuchBucket", "The specified bucket does not exist"],
        },
        "myqcloud.com": {
            "service": "Tencent COS",
            "error_patterns": ["NoSuchBucket", "does not exist"],
        },
    }

    def _check_takeover(self, domain: str, cname: str) -> dict | None:
        """检测 CNAME 是否指向已释放的云服务（可被接管）"""
        for sig, info in self.CNAME_TAKEOVER_SERVICES.items():
            if sig not in cname:
                continue

            for scheme in ["https", "http"]:
                url = f"{scheme}://{domain}"
                try:
                    resp = self.http_get(url, timeout=8)
                    if not resp:
                        continue

                    text = resp.text[:2000]
                    status = resp.status_code

                    if status in (404, 403):
                        return {"service": info["service"], "evidence": f"HTTP {status}: " + text[:150]}

                    for pat in info["error_patterns"]:
                        if pat in text:
                            return {"service": info["service"], "evidence": f"匹配模式 '{pat}': " + text[:150]}
                except Exception:
                    pass
            break

        return None

    def _has_cdn_ip(self, domain: str) -> bool:
        """判断域名是否使用 CDN（查询已有资产）"""
        existing = self.db.get_asset_values("ip_cdn")
        domain_base = normalize_domain(domain)
        # 简单匹配：是否有 CDN IP 关联到这个域名
        return len(existing) > 0

    def _get_favicon_hash(self, domain: str) -> str | None:
        for scheme in ["https", "http"]:
            try:
                url = f"{scheme}://{domain}/favicon.ico"
                resp = self.http_get(url, timeout=8)
                if not resp or resp.status_code != 200:
                    continue

                content = resp.content
                if len(content) < 50:
                    continue

                b64 = codecs.encode(content, "base64")
                fav_hash = mmh3.hash(b64)
                return str(fav_hash)
            except Exception:
                try:
                    url = f"{scheme}://{domain}"
                    resp = self.http_get(url, timeout=8)
                    if resp and resp.status_code == 200:
                        match = re.search(
                            r'<link[^>]*rel=["\'](?:shortcut )?icon["\'][^>]*href=["\']([^"\']+)["\']',
                            resp.text[:10000], re.IGNORECASE
                        )
                        if match:
                            fav_url = match.group(1)
                            if fav_url.startswith("//"):
                                fav_url = scheme + ":" + fav_url
                            elif fav_url.startswith("/"):
                                fav_url = f"{scheme}://{domain}{fav_url}"
                            elif not fav_url.startswith("http"):
                                fav_url = f"{scheme}://{domain}/{fav_url}"
                            fresp = self.http_get(fav_url, timeout=8)
                            if fresp and fresp.status_code == 200 and len(fresp.content) > 50:
                                b64 = codecs.encode(fresp.content, "base64")
                                return str(mmh3.hash(b64))
                except Exception:
                    pass
        return None


if __name__ == "__main__":
    CdnIpCollector.main()
