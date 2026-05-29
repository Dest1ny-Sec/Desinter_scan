"""
⑫ 移动资产收集
- 搜索 APK 下载链接（通过搜索引擎 + 常见应用商店）
- 小程序探测（微信/支付宝搜索）
- 提取移动端 API 端点
"""
import re
from urllib.parse import urljoin
from collectors.base import BaseCollector
from core.utils import build_http_url


class MobileCollector(BaseCollector):
    def run_impl(self) -> str:
        count = 0
        domain = self.target

        # 1. 搜索 APK 下载链接
        self.log("搜索 APK 下载链接...")
        count += self._search_apk(domain)

        # 2. 从已知页面提取 APK 链接
        self.log("从页面提取 APK 链接...")
        count += self._extract_apk_from_pages()

        # 3. 检测移动端 API
        self.log("检测移动端 API...")
        count += self._detect_mobile_api()

        return f"发现 {count} 条移动资产"

    def _search_apk(self, domain: str) -> int:
        """搜索引擎搜索 APK"""
        c = 0
        company = domain.split(".")[0]

        # 百度搜索 APK
        queries = [
            f"{company} apk 下载",
            f"{domain} android app",
            f"{company} 安卓 下载",
        ]
        for q in queries[:1]:  # 只用一个，避免被ban
            try:
                resp = self.http_get(
                    f"https://www.baidu.com/s?wd={q}",
                    headers={"User-Agent": "Mozilla/5.0 (compatible; InfoCollector/1.0)"}
                )
                if resp and resp.status_code == 200:
                    # 提取 APK 链接
                    apk_urls = re.findall(r'(https?://[^\s"\']+\.apk)', resp.text)
                    for url in apk_urls[:10]:
                        self.save("mobile", url, {"type": "apk", "source": "baidu"})
                        c += 1
            except Exception as e:
                self.log(f"APK search: {e}")

        # 常见应用商店
        pkg = f"com.{company}.*"
        self.save("mobile", pkg, {"type": "package_guess", "source": "heuristic"})
        c += 1

        return c

    def _extract_apk_from_pages(self) -> int:
        """从已爬取页面提取 APK 链接"""
        c = 0
        urls = self.db.get_asset_values("url")
        for url in (urls or [])[:30]:
            resp = self.http_get(url)
            if not resp or not resp.text:
                continue
            apk_urls = re.findall(r'(https?://[^\s"\'<>]+\.apk)', resp.text)
            for apk_url in apk_urls[:10]:
                self.save("mobile", apk_url, {"type": "apk_page", "from": url})
                c += 1
        return c

    def _detect_mobile_api(self) -> int:
        """检测移动端 API 特征"""
        c = 0
        domains = self.db.get_asset_values("domain")
        for domain in (domains or [self.target])[:30]:
            for scheme in ["https", "http"]:
                url = build_http_url(domain, scheme)
                resp = self.http_get(url)
                if not resp:
                    continue

                body = resp.text[:10000].lower()
                # 移动端 API 特征
                mobile_patterns = [
                    (r'/api/v[12]/app/', "app_api"),
                    (r'/mapi/', "mobile_api"),
                    (r'/app_api/', "app_api"),
                    (r'"version":\s*"[0-9.]+"', "api_version"),
                    (r'/api/app/', "app_api"),
                    (r'weixin', "wechat_related"),
                    (r'miniprogram', "miniprogram"),
                    (r'wx\.[a-z]+\.', "wechat_sdk"),
                    (r'alipay', "alipay_related"),
                ]
                for pattern, ptype in mobile_patterns:
                    if re.search(pattern, body):
                        self.save("api", url, {"type": ptype, "domain": domain})
                        c += 1
                break
        return c


if __name__ == "__main__":
    MobileCollector.main()
