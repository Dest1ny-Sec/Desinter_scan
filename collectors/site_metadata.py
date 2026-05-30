"""
⑳ 站点元数据收集 — robots.txt / sitemap.xml / 邮箱 / 第三方服务
零依赖，从已发现的 URL 中提取隐藏资产
"""
import re
from urllib.parse import urljoin, urlparse
from collections import Counter
from collectors.base import BaseCollector

# 第三方服务域名特征
THIRD_PARTY_SERVICES = {
    "zendesk": {"pattern": r'([a-z0-9][a-z0-9.-]*\.zendesk\.com)', "label": "Zendesk工单"},
    "atlassian": {"pattern": r'([a-z0-9][a-z0-9.-]*\.atlassian\.net)', "label": "Atlassian/Jira"},
    "statuspage": {"pattern": r'([a-z0-9][a-z0-9.-]*\.statuspage\.io)', "label": "StatusPage"},
    "helpscout": {"pattern": r'([a-z0-9][a-z0-9.-]*\.helpscoutdocs\.com)', "label": "HelpScout"},
    "intercom": {"pattern": r'([a-z0-9][a-z0-9.-]*\.intercom\.io)', "label": "Intercom"},
    "readme": {"pattern": r'([a-z0-9][a-z0-9.-]*\.readme\.io)', "label": "ReadMe文档"},
    "slack": {"pattern": r'([a-z0-9][a-z0-9.-]*\.slack\.com)', "label": "Slack工作区"},
    "shopify": {"pattern": r'([a-z0-9][a-z0-9.-]*\.myshopify\.com)', "label": "Shopify"},
    "freshdesk": {"pattern": r'([a-z0-9][a-z0-9.-]*\.freshdesk\.com)', "label": "FreshDesk"},
    "typeform": {"pattern": r'([a-z0-9][a-z0-9.-]*\.typeform\.com)', "label": "Typeform"},
    "surveymonkey": {"pattern": r'([a-z0-9][a-z0-9.-]*\.surveymonkey\.com)', "label": "SurveyMonkey"},
    "mailchimp": {"pattern": r'([a-z0-9][a-z0-9.-]*\.list-manage\.com)', "label": "Mailchimp"},
    "google_analytics": {"pattern": r'(UA-\d{4,9}-\d{1,4}|G-[A-Z0-9]{10,12})', "label": "Google Analytics ID"},
}


class SiteMetadataCollector(BaseCollector):
    """从页面 HTML 中提取隐藏资产"""

    def run_impl(self) -> str:
        urls = self.db.get_asset_values("url")
        domains = self.db.get_asset_values("domain")
        if not domains:
            domains = self.db.get_asset_values("subdomain")

        if not urls and not domains:
            domains = [self.target]

        working_domains: set[str] = set()
        if urls:
            for u in urls:
                p = urlparse(u)
                if p.hostname:
                    working_domains.add(p.hostname)
        for d in (domains or [])[:50]:
            working_domains.add(d)

        new_assets = 0
        all_emails: set[str] = set()
        robot_paths: dict[str, list[str]] = {}
        sitemap_urls: set[str] = set()
        third_party: dict[str, list[str]] = {}
        interesting_headers: dict[str, dict] = {}

        for domain in list(working_domains)[:30]:
            self.log(f"分析 {domain}")
            base = f"https://{domain}"

            # 1. robots.txt
            for scheme in ("https", "http"):
                try:
                    resp = self.http_get(f"{scheme}://{domain}/robots.txt", timeout=8)
                    if resp and resp.status_code == 200 and resp.text and len(resp.text) > 10:
                        disallows = re.findall(r'^\s*Disallow:\s*(.+)', resp.text, re.MULTILINE | re.IGNORECASE)
                        if disallows:
                            robot_paths[domain] = [d.strip()[:200] for d in disallows[:50]]
                            for path in robot_paths[domain]:
                                full_url = f"{scheme}://{domain}{path}"
                                self.save("robots_disallow", full_url, {"domain": domain, "source": "robots.txt"})
                                new_assets += 1
                        # sitemap
                        sitemaps = re.findall(r'^\s*(?:Sitemap|SiteMap):\s*(.+)', resp.text, re.MULTILINE | re.IGNORECASE)
                        for s in sitemaps:
                            sitemap_urls.add(s.strip())
                        break
                except Exception:
                    pass

            # 2. sitemap.xml
            for sitemap_url in list(sitemap_urls) + [f"{base}/sitemap.xml"]:
                try:
                    resp = self.http_get(sitemap_url, timeout=10)
                    if resp and resp.status_code == 200 and resp.text:
                        urls_found = re.findall(r'<loc>\s*([^<]+)\s*</loc>', resp.text, re.IGNORECASE)
                        for u in urls_found[:200]:
                            if u.startswith("http") and domain in u:
                                self.save("sitemap_url", u[:300], {"source": "sitemap.xml"})
                                new_assets += 1
                                # 从 URL 提取子域
                                p = urlparse(u)
                                if p.hostname and domain in p.hostname:
                                    self.save("domain", p.hostname, {"source": "sitemap"})
                except Exception:
                    pass

            # 3. HTML 分析（首页 + 1 个内页）
            for page_url in [base, f"{base}/about", f"{base}/contact"]:
                try:
                    resp = self.http_get(page_url, timeout=8)
                    if not resp or resp.status_code != 200:
                        continue
                    html = resp.text[:50000]
                    page_host = urlparse(page_url).hostname or domain

                    # 邮件地址
                    emails = set(re.findall(
                        r'[a-zA-Z0-9][a-zA-Z0-9._%+-]*@' + re.escape(domain.split(".")[-2]) + r'\.[a-zA-Z]{2,}',
                        html
                    ))
                    all_emails.update(emails)

                    # 第三方服务域名（从 script/iframe/link/a）
                    for svc_name, svc_info in THIRD_PARTY_SERVICES.items():
                        matches = re.findall(svc_info["pattern"], html, re.IGNORECASE)
                        if matches:
                            if svc_name not in third_party:
                                third_party[svc_name] = []
                            for m in matches:
                                val = m if isinstance(m, str) else m[0]
                                if val not in third_party[svc_name]:
                                    third_party[svc_name].append(val)
                            third_party[svc_name] = list(set(third_party[svc_name]))

                    # 提取所有外链域名
                    external_domains = set()
                    for href in re.findall(r'(?:href|src|action|data-url)=["\'](https?://[^"\']+)["\']', html, re.IGNORECASE):
                        p = urlparse(href)
                        if p.hostname and p.hostname != page_host:
                            ext = p.hostname
                            if any(s in ext for s in ["zendesk", "atlassian", "intercom", "statuspage",
                                                       "helpscout", "slack", "typeform", "freshdesk"]):
                                external_domains.add(ext)
                    for ext in external_domains:
                        self.save("third_party_domain", ext, {"from_url": page_url, "source": "html_link"})
                        new_assets += 1

                    # HTTP 响应头中的有趣信息
                    interesting_header_keys = ["X-Powered-By", "X-Generator", "X-Backend-Server",
                                               "X-Runtime", "X-Version", "Server", "Via",
                                               "X-Cache", "X-Amz-Request-Id", "CF-Ray"]
                    for key in interesting_header_keys:
                        val = resp.headers.get(key)
                        if val and val.strip():
                            if domain not in interesting_headers:
                                interesting_headers[domain] = {}
                            interesting_headers[domain][key] = val.strip()[:200]

                    break  # 只抓首页，内页有需要可开
                except Exception:
                    pass

        # 保存邮件
        for email in all_emails:
            if self.save("email", email, {"source": "html_extraction"}):
                new_assets += 1

        # 保存第三方服务
        for svc, items in third_party.items():
            for item in items[:10]:
                label = THIRD_PARTY_SERVICES.get(svc, {}).get("label", svc)
                self.save("third_party", item, {"type": label, "service": svc})

        # 保存有趣的响应头
        for domain, headers in interesting_headers.items():
            self.save("tech_header", domain, {"headers": headers, "source": "http_response"})

        return (f"robots:{sum(len(v) for v in robot_paths.values())} "
                f"sitemap:{len(sitemap_urls)} "
                f"邮箱:{len(all_emails)} "
                f"第三方:{sum(len(v) for v in third_party.values())} "
                f"新增 {new_assets}")


if __name__ == "__main__":
    SiteMetadataCollector.main()
