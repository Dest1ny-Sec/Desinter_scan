"""
⑩ JS 敏感信息提取
- 爬取页面中的 JS 文件 + 字典爆破常见 JS 路径
- 提取 API 端点、URL、子域名
- 检测密钥泄露 (AK/SK、token、password)
"""
import re
import json
from urllib.parse import urljoin, urlparse
from collectors.base import BaseCollector
from core.utils import build_http_url, read_lines

# 敏感信息正则
SECRET_PATTERNS = [
    (r'(?:access[_-]?key|AccessKey|AKID)[\'"]?\s*[:=]\s*[\'"]([A-Za-z0-9+/=]{16,64})[\'"]', "AK/SK 密钥"),
    (r'(?:secret[_-]?key|SecretKey)[\'"]?\s*[:=]\s*[\'"]([A-Za-z0-9+/=]{16,64})[\'"]', "AK/SK 密钥"),
    (r'(?:api[_-]?key|apiKey)[\'"]?\s*[:=]\s*[\'"]([A-Za-z0-9._-]{16,128})[\'"]', "API Key"),
    (r'(?:token|access_token)[\'"]?\s*[:=]\s*[\'"]([A-Za-z0-9._\-]{16,256})[\'"]', "Token"),
    (r'(?:password|passwd|pwd)[\'"]?\s*[:=]\s*[\'"]([^\'"]{4,64})[\'"]', "密码"),
    (r'(?:jdbc|mysql|mongodb|redis|postgresql)://[^\s\'"]+', "数据库连接串"),
    (r'(?:bucket|Bucket)[\'"]?\s*[:=]\s*[\'"]([a-z0-9.-]{3,63})[\'"]', "OSS Bucket"),
    (r'(?:appid|AppId|app_id)[\'"]?\s*[:=]\s*[\'"]([A-Za-z0-9_-]{8,64})[\'"]', "App ID"),
    (r'(?:private[_-]?key|privateKey)[\'"]?\s*[:=]\s*[\'"](-----BEGIN[^)]+)', "私钥"),
]


class JsApiCollector(BaseCollector):
    def run_impl(self) -> str:
        domains = self.db.get_asset_values("domain")
        if not domains:
            domains = self.db.get_asset_values("subdomain")
        if not domains:
            domains = [self.target]

        api_found = 0
        secret_found = 0

        # 加载 JS 路径字典
        js_wordlist = read_lines(self._cfg("js_file_wordlist", "./data/js_files.txt"))

        for domain in domains[:30]:
            self.log(f"提取 {domain}")
            for scheme in ["https", "http"]:
                base = build_http_url(domain, scheme)
                resp = self.http_get(base)
                if not resp or resp.status_code >= 500:
                    continue

                html = resp.text
                # 提取页面中的 JS 文件
                js_urls = self._extract_js_urls(base, html)

                # 字典爆破常见 JS 路径
                for js_path in js_wordlist:
                    js_url = base.rstrip("/") + "/" + js_path.lstrip("/")
                    js_urls.append(js_url)

                # 从 HTML 中提取 API
                api_found += self._extract_endpoints(base, html)

                # 爬取 JS 文件
                for js_url in js_urls[:30]:
                    js_resp = self.http_get(js_url)
                    if not js_resp or not js_resp.text:
                        continue
                    js_code = js_resp.text[:50000]
                    api_found += self._extract_endpoints(base, js_code)
                    secret_found += self._extract_secrets(js_url, js_code)

                break

        return f"提取 {api_found} 个 API 端点, {secret_found} 处敏感信息"

    def _extract_js_urls(self, base: str, html: str) -> list[str]:
        """从 HTML 提取 JS 文件 URL"""
        js_urls = set()
        # <script src="...">
        for m in re.finditer(r'<script[^>]+src=["\']([^"\']+)["\']', html, re.IGNORECASE):
            js_url = urljoin(base, m.group(1))
            if js_url.endswith(".js") or ".js?" in js_url:
                js_urls.add(js_url)
        # webpack chunks
        for m in re.finditer(r'["\']([^"\']*\.js(?:\.map)?)["\']', html):
            chunk_url = urljoin(base, m.group(1))
            js_urls.add(chunk_url)
        return list(js_urls)[:40]

    def _extract_endpoints(self, base: str, text: str) -> int:
        """提取 API 端点"""
        c = 0
        # 匹配路径模式
        patterns = [
            r'["\']((?:/(?:api|v[12])?/[a-zA-Z0-9_/\-?&=.:%]+))["\']',
            r'["\']((?:/api/[a-zA-Z0-9_/\-]+))["\']',
            r'baseURL\s*:\s*["\']([^"\']+)["\']',
            r'url\s*:\s*["\']([^"\']+(?:/api/)[^"\']*)["\']',
            r'path\s*:\s*["\']([/"][a-zA-Z0-9_/\-]+)["\']',
            r'["\']((?:/v[12]/[a-zA-Z0-9_/\-]+))["\']',
        ]
        seen = set()
        for pat in patterns:
            for m in re.finditer(pat, text, re.IGNORECASE):
                endpoint = m.group(1)
                if endpoint not in seen and len(endpoint) > 3:
                    seen.add(endpoint)
                    url = urljoin(base, endpoint)
                    self.save("api", url, {"endpoint": endpoint})
                    c += 1
        return c

    def _extract_secrets(self, source_url: str, text: str) -> int:
        """提取敏感信息（密钥/密码/Token等）"""
        c = 0
        for pattern, secret_type in SECRET_PATTERNS:
            for m in re.finditer(pattern, text):
                value = m.group(1)
                # 过滤明显误报
                skip_keywords = ["example", "test", "placeholder", "your-", "xxx", "TODO", "<your"]
                if any(k in value.lower() for k in skip_keywords):
                    continue
                self.save("leak", source_url, {
                    "type": "js_secret",
                    "secret_type": secret_type,
                    "value_preview": value[:50] + ("..." if len(value) > 50 else ""),
                    "source": source_url,
                })
                c += 1
        return c


if __name__ == "__main__":
    JsApiCollector.main()
