"""
⑧ CMS / 技术栈指纹识别
- 优先 WhatWeb
- 内置正则指纹匹配（从响应 body/headers 中识别）
"""
import re
import json
import os
from collectors.base import BaseCollector
from core.utils import build_http_url, run_cmd, tool_available, log

# 内置指纹库（精简版，生产环境可扩展）
CMS_FINGERPRINTS = {
    "WordPress": [
        (r'wp-content/', "body"),
        (r'wordpress', "meta"),
        (r'/wp-json/', "body"),
    ],
    "DedeCMS": [
        (r'DedeCMS', "body"),
        (r'powered by dedecms', "body"),
    ],
    "ThinkPHP": [
        (r'ThinkPHP', "body"),
        (r'thinkphp', "cookies"),
        (r'PHPSESSID', "cookies"),
    ],
    "Laravel": [
        (r'laravel_session', "cookies"),
        (r'XSRF-TOKEN', "cookies"),
    ],
    "Spring Boot": [
        (r'X-Application-Context', "headers"),
        (r'{"timestamp"', "body"),
        (r'"status":', "body"),
    ],
    "Tomcat": [
        (r'Apache Tomcat', "body"),
        (r'Apache-Coyote', "headers"),
    ],
    "Nginx": [
        (r'nginx', "server"),
    ],
    "Apache": [
        (r'Apache', "server"),
    ],
    "IIS": [
        (r'Microsoft-IIS', "server"),
        (r'ASP.NET', "headers"),
    ],
    "Jenkins": [
        (r'Jenkins', "body"),
        (r'X-Jenkins', "headers"),
    ],
    "Nacos": [
        (r'nacos', "body"),
        (r'console-ui/public/', "body"),
    ],
    "Swagger": [
        (r'swagger-ui', "body"),
        (r'swagger', "body"),
    ],
    "phpMyAdmin": [
        (r'phpMyAdmin', "body"),
        (r'pma_username', "body"),
    ],
    "Jira": [
        (r'jira', "body"),
        (r'atlassian', "body"),
    ],
    "Confluence": [
        (r'confluence', "body"),
    ],
    "GitLab": [
        (r'gitlab', "body"),
    ],
    "Weblogic": [
        (r'WebLogic', "body"),
        (r'console.portal', "body"),
    ],
    "Shiro": [
        (r'rememberMe=', "cookies"),
        (r'deleteMe', "cookies"),
    ],
    "Struts2": [
        (r'struts', "body"),
        (r'.action', "url"),
    ],
}


class CmsFingerCollector(BaseCollector):
    def run_impl(self) -> str:
        domains = self.db.get_asset_values("domain")
        if not domains:
            domains = self.db.get_asset_values("subdomain")
        if not domains:
            domains = [self.target]

        found = 0

        for domain in domains[:50]:
            # 优先 WhatWeb
            if tool_available("whatweb"):
                found += self._whatweb(domain)

            # 内置指纹补充
            for scheme in ["https", "http"]:
                url = build_http_url(domain, scheme)
                resp = self.http_get(url)
                if not resp:
                    continue
                found += self._fingerprint_match(domain, url, resp)
                break

        return f"识别 {len(domains[:50])} 个域名, 发现 {found} 条技术栈"

    def _whatweb(self, domain: str) -> int:
        c = 0
        for scheme in ["https://", "http://"]:
            out, err, rc = run_cmd(
                ["whatweb", "--no-errors", "--colour=never", scheme + domain],
                timeout=30
            )
            if out.strip():
                self.save("cms", domain, {"whatweb": out.strip(), "url": scheme + domain})
                c += 1
                break
        return c

    def _fingerprint_match(self, domain: str, url: str, resp) -> int:
        c = 0
        body = resp.text[:10000] if resp.text else ""
        headers_str = json.dumps(dict(resp.headers), ensure_ascii=False).lower()
        cookies_str = json.dumps(dict(resp.cookies), ensure_ascii=False).lower()
        server = resp.headers.get("Server", "").lower()

        for cms_name, patterns in CMS_FINGERPRINTS.items():
            for pattern, location in patterns:
                matched = False
                if location == "body":
                    matched = bool(re.search(pattern, body, re.IGNORECASE))
                elif location == "headers":
                    matched = bool(re.search(pattern, headers_str, re.IGNORECASE))
                elif location == "cookies":
                    matched = bool(re.search(pattern, cookies_str, re.IGNORECASE))
                elif location == "server":
                    matched = bool(re.search(pattern, server, re.IGNORECASE))
                elif location == "meta":
                    matched = bool(re.search(pattern, body, re.IGNORECASE))
                elif location == "url":
                    matched = bool(re.search(pattern, url, re.IGNORECASE))

                if matched:
                    self.save("cms", domain, {"cms": cms_name, "method": f"builtin:{location}:{pattern}"})
                    c += 1
                    break
        return c


if __name__ == "__main__":
    CmsFingerCollector.main()
