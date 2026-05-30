"""
⑨ 源码泄露探测
检测：.git/.svn/.DS_Store、备份文件、配置文件泄露
"""
import re
import json
from collectors.base import BaseCollector
from core.utils import build_http_url, log

# 泄露检测路径
LEAK_CHECKS = {
    ".git 源码泄露": [
        "/.git/HEAD",
        "/.git/config",
        "/.git/index",
    ],
    ".svn 源码泄露": [
        "/.svn/entries",
        "/.svn/wc.db",
    ],
    ".DS_Store 泄露": [
        "/.DS_Store",
    ],
    "备份文件泄露": [
        "/backup.zip", "/backup.rar", "/backup.tar.gz", "/backup.sql",
        "/wwwroot.zip", "/www.zip", "/web.zip", "/code.zip",
        "/source.zip", "/site.zip", "/wwwroot.rar",
        "/database.sql", "/db.sql", "/dump.sql",
    ],
    "配置文件泄露": [
        "/.env", "/.env.backup", "/.env.example",
        "/config.php.bak", "/config.php~",
        "/wp-config.php.bak", "/wp-config.php~",
        "/web.config", "/WEB-INF/web.xml",
    ],
    "IDE 配置泄露": [
        "/.vscode/sftp.json",
        "/.idea/workspace.xml",
    ],
    "Composer 泄露": [
        "/composer.json", "/composer.lock",
    ],
    "npm 泄露": [
        "/package.json", "/package-lock.json",
    ],
    "Yarn 泄露": [
        "/yarn.lock",
    ],
    "Swagger/API 文档": [
        "/swagger-ui.html", "/swagger-ui/index.html",
        "/v2/api-docs", "/v3/api-docs", "/api-docs", "/doc.html",
    ],
    "Druid 监控": [
        "/druid/index.html", "/druid/login.html",
    ],
    "Actuator 端点": [
        "/actuator", "/actuator/health", "/actuator/env",
        "/actuator/mappings", "/actuator/beans", "/actuator/configprops",
        "/actuator/heapdump",
    ],
    "phpinfo": [
        "/phpinfo.php", "/info.php", "/test.php", "/php.php",
    ],
}

# WAF 页面特征 — 匹配任一个就是假阳性
WAF_PATTERNS = [
    r'<meta\s+name="aliyun_waf"',
    r'alibaba\s+cloud\s+waf',
    r'<title>\s*405\s*</title>',
    r'"error_msg"\s*:\s*"not allowed"',
    r'cloudflare-error',
    r'captcha-delay',
    r'<title>\s*Just a moment\.\.\.',
    r'challenge-platform',
    r'_cf_chl_opt',
    r'<title>\s*Access\s+Denied\s*</title>',
    r'request blocked',
]


def _is_waf(content: str, content_type: str = "") -> bool:
    """检测响应内容是否为 WAF 拦截页"""
    c = content[:2000]
    for pat in WAF_PATTERNS:
        if re.search(pat, c, re.IGNORECASE):
            return True
    return False


def _is_html(content: str) -> bool:
    """检测内容是否为 HTML"""
    c = content.strip().lower()[:500]
    return any(tag in c for tag in ["<!doctype html", "<html", "<head", "<body", "<meta ", "<title>"])


def _verify_json(content: str, expected_keys: list[str]) -> bool:
    """验证 JSON 内容并检查是否包含预期 key"""
    try:
        obj = json.loads(content)
        for key in expected_keys:
            if key in obj:
                return True
        return False  # 无预期 key 匹配 → 假阳性
    except (json.JSONDecodeError, TypeError):
        return False


# 每种路径的验证规则：
# - html_ok: 该路径本身应该返回 HTML（如 Druid、Swagger UI）
# - json_keys: 期望的 JSON key（composer.json、package.json 等）
# - content_sig: 文本内容正则签名
# - binary_magic: 二进制文件魔术字节（b 前缀表示 bytes）
# - not_html: 不应返回 HTML（如 .env、.git/index 等）

VERIFY_RULES: dict[str, dict] = {}

def _rule(path: str, **kwargs) -> None:
    VERIFY_RULES[path] = kwargs

_rule("/.git/HEAD", content_sig=r"ref: refs/heads/", not_html=True)
_rule("/.git/config", content_sig=r"\[core\]", not_html=True)
_rule("/.git/index", not_html=True)  # 二进制，无固定文本签名
_rule("/.svn/entries", content_sig=r"(has-props|dir\s*\nfile)", not_html=True)
_rule("/.svn/wc.db", not_html=True)
_rule("/.DS_Store", not_html=True)
_rule("/.env", content_sig=r"[A-Z_]+=\S+", not_html=True)
_rule("/.env.backup", content_sig=r"[A-Z_]+=\S+", not_html=True)
_rule("/.env.example", content_sig=r"[A-Z_]+=\S+", not_html=True)
_rule("/web.config", content_sig=r"<configuration>")
_rule("/WEB-INF/web.xml", content_sig=r"<web-app")
_rule("/composer.json", json_keys=["require"])
_rule("/composer.lock", json_keys=["packages"])
_rule("/package.json", json_keys=["name"])
_rule("/package-lock.json", json_keys=["lockfileVersion"])
_rule("/yarn.lock", not_html=True)  # Yarn 是自定义格式
_rule("/.vscode/sftp.json", json_keys=["protocol", "host"])
_rule("/.idea/workspace.xml", content_sig=r"<\?xml|<project")
_rule("/v2/api-docs", json_keys=["swagger", "paths"])
_rule("/v3/api-docs", json_keys=["openapi", "paths"])
_rule("/api-docs", json_keys=["swagger", "paths", "openapi"])
_rule("/doc.html", content_sig=r"(swagger|knife4j|api-doc)", html_ok=True)
_rule("/druid/index.html", content_sig=r"(Druid|druid\.common|datasource)", html_ok=True)
_rule("/druid/login.html", content_sig=r"(Druid|druid)", html_ok=True)
_rule("/swagger-ui.html", content_sig=r"(swagger|Swagger)", html_ok=True)
_rule("/swagger-ui/index.html", content_sig=r"(swagger|Swagger)", html_ok=True)
_rule("/actuator", json_keys=["_links"])
_rule("/actuator/health", json_keys=["status"])
_rule("/actuator/env", json_keys=["propertySources"])
_rule("/actuator/mappings", json_keys=["contexts"])
_rule("/actuator/beans", json_keys=["contexts"])
_rule("/actuator/configprops", json_keys=["contexts"])
_rule("/actuator/heapdump", not_html=True)  # 二进制
_rule("/phpinfo.php", content_sig=r"(phpinfo|PHP Version|phpinfo\(\))", html_ok=True)
_rule("/info.php", content_sig=r"(phpinfo|PHP Version|phpinfo\(\))", html_ok=True)
_rule("/test.php", html_ok=True)
_rule("/php.php", content_sig=r"(phpinfo|PHP Version|phpinfo\(\))", html_ok=True)

# 备份文件 — 统一规则：不能是 HTML，且要么有二进制魔术字节，要么有 SQL 特征
for _p in ["/backup.zip", "/backup.rar", "/wwwroot.zip", "/www.zip", "/web.zip",
           "/code.zip", "/source.zip", "/site.zip", "/wwwroot.rar"]:
    _rule(_p, not_html=True)
for _p in ["/backup.sql", "/database.sql", "/db.sql", "/dump.sql"]:
    _rule(_p, content_sig=r"(CREATE TABLE|INSERT INTO|-- MySQL|-- phpMyAdmin)", not_html=True)
_rule("/backup.tar.gz", not_html=True)
_rule("/config.php.bak", content_sig=r"<\?php|\$[a-zA-Z_]")
_rule("/config.php~", content_sig=r"<\?php|\$[a-zA-Z_]")
_rule("/wp-config.php.bak", content_sig=r"(DB_NAME|DB_PASSWORD|wp_)")
_rule("/wp-config.php~", content_sig=r"(DB_NAME|DB_PASSWORD|wp_)")


class SourceLeakCollector(BaseCollector):
    def run_impl(self) -> str:
        domains = self.db.get_asset_values("domain")
        if not domains:
            domains = self.db.get_asset_values("subdomain")
        if not domains:
            domains = [self.target]

        found_total = 0
        leak_summary: dict[str, int] = {}

        for domain in domains[:50]:
            # 熔断跳过
            if self.is_domain_dead(domain):
                continue

            self.log(f"检查 {domain}")
            waf_test_url = f"https://{domain}/__nonexistent_test_2026__"
            waf_resp = self.http_get(waf_test_url)
            waf_size = len(waf_resp.text) if waf_resp else -1
            waf_status = waf_resp.status_code if waf_resp else -1

            # WAF 返回 200 + 固定大小 → 所有路径都不可信
            waf_fake_200 = (waf_status == 200 and waf_size > 100)

            for scheme in ["https", "http"]:
                base = build_http_url(domain, scheme).rstrip("/")
                resp = self.http_get(base)
                if not resp or resp.status_code >= 500:
                    continue

                size_seen: set[int] = set()  # 同一域名的响应大小集合

                for leak_type, paths in LEAK_CHECKS.items():
                    for path in paths:
                        # 域名已熔断则跳过剩余路径
                        if self.is_domain_dead(domain):
                            break
                        url = base + path
                        r = self.http_get(url)
                        if not r:
                            continue
                        if r.status_code not in (200, 403):
                            continue

                        content = r.text
                        content_len = len(content)
                        content_type = r.headers.get("content-type", "")

                        # === 多维度假阳性过滤 ===

                        # 1. WAF 页面检测（所有路径适用）
                        if _is_waf(content, content_type):
                            continue

                        # 2. 与不存在的路径返回相同大小 → WAF 统一页面
                        if waf_fake_200 and content_len == waf_size:
                            continue

                        # 3. 同一域名多个路径返回相同大小 → 可疑
                        if content_len in size_seen and content_len > 200:
                            continue
                        size_seen.add(content_len)

                        # 4. 按路径类型验证内容
                        rule = VERIFY_RULES.get(path, {})
                        not_html = rule.get("not_html", False)
                        html_ok = rule.get("html_ok", False)
                        json_keys = rule.get("json_keys", [])
                        content_sig = rule.get("content_sig", "")

                        confirmed = True

                        if not_html and _is_html(content):
                            # 期望非 HTML 但返回了 HTML → 假阳性
                            confirmed = False
                        elif json_keys:
                            confirmed = _verify_json(content, json_keys)
                        elif content_sig:
                            confirmed = bool(re.search(content_sig, content[:3000]))
                        elif html_ok:
                            confirmed = True  # HTML 页面，由 WAF 检测负责过滤
                        elif not_html:
                            # 无具体签名但期望非 HTML → 已通过 not_html 检查
                            confirmed = True

                        if not confirmed:
                            continue

                        self.save("leak", url, {
                            "type": leak_type,
                            "path": path,
                            "status": r.status_code,
                            "length": content_len,
                            "content_type": content_type,
                            "confirmed": True,
                        })
                        found_total += 1
                        leak_summary[leak_type] = leak_summary.get(leak_type, 0) + 1
                break  # 只试一个 scheme

        summary_str = ", ".join(f"{k}:{v}" for k, v in sorted(leak_summary.items()))
        return f"发现 {found_total} 处泄露 ({summary_str})" if summary_str else "未发现泄露"


if __name__ == "__main__":
    SourceLeakCollector.main()
