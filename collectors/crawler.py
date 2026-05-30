"""
⑪ Web 爬虫
- 从已发现的 URL 中爬取页面
- 提取隐藏子域名、外链、表单 action
- 发现更多攻击面
"""
import re
from urllib.parse import urljoin, urlparse
from collectors.base import BaseCollector
from core.utils import build_http_url, normalize_domain


class CrawlerCollector(BaseCollector):
    def run_impl(self) -> str:
        urls = self.db.get_asset_values("url")
        domains = self.db.get_asset_values("domain")
        if not domains:
            domains = self.db.get_asset_values("subdomain")

        # 构建待爬列表
        to_crawl: list[str] = []
        seen = set()

        for domain in (domains or [self.target])[:20]:
            for scheme in ["https", "http"]:
                url = build_http_url(domain, scheme)
                if url not in seen:
                    to_crawl.append(url)
                    seen.add(url)

        for url in (urls or [])[:50]:
            if url not in seen:
                to_crawl.append(url)
                seen.add(url)

        found_subs = 0
        found_links = 0

        for url in to_crawl[:50]:
            self.log(f"爬取 {url[:60]}")
            resp = self.http_get(url)
            if not resp or not resp.text:
                continue

            html = resp.text[:100000]
            root_domain = normalize_domain(self.target)

            # 提取所有链接
            links = re.findall(r'href=["\']([^"\']+)["\']', html, re.IGNORECASE)
            links += re.findall(r'src=["\']([^"\']+)["\']', html, re.IGNORECASE)
            links += re.findall(r'action=["\']([^"\']+)["\']', html, re.IGNORECASE)

            for link in links:
                full_url = urljoin(url, link)
                parsed = urlparse(full_url)
                host = parsed.hostname or ""

                # 同根域名的子域名
                if host.endswith("." + root_domain) or host == root_domain:
                    domain = normalize_domain(host)
                    if domain != root_domain:
                        if self.save("domain", domain, {"source": "crawler", "from": url}):
                            found_subs += 1

                # 保存发现的 URL
                if host:
                    path = parsed.path
                    if path and path != "/" and len(path) > 1:
                        if self.save("url", full_url.split("?")[0], {"source": "crawler"}):
                            found_links += 1

            # 从注释中提取
            comments = re.findall(r'<!--(.*?)-->', html, re.DOTALL)
            for comment in comments:
                urls_in_comment = re.findall(r'https?://[^\s<>"\']+', comment)
                for u in urls_in_comment:
                    parsed = urlparse(u)
                    if parsed.hostname and parsed.hostname.endswith(root_domain):
                        self.save("url", u, {"source": "crawler_comment"})
                        found_links += 1

        return f"爬取 {len(to_crawl[:50])} 个页面, 发现 {found_subs} 个子域名 + {found_links} 个链接"


if __name__ == "__main__":
    CrawlerCollector.main()
