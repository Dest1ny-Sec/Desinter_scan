"""
⑦ 目录扫描
- 优先使用 dirsearch 工具（默认 9638 字典）
- 内置降级扫描：SENSITIVE_PATHS + directories_vulns.txt 平台专属路径
- 深度模式：45522 全量字典
"""
import os
from collectors.base import BaseCollector
from core.utils import build_http_url, run_cmd, run_cmd_streaming, tool_available, log, read_lines

# 快速敏感路径（始终扫描）
SENSITIVE_PATHS = [
    "/admin", "/login", "/manager", "/console", "/dashboard",
    "/api", "/swagger", "/swagger-ui.html", "/actuator", "/actuator/health",
    "/druid", "/druid/index.html", "/phpinfo.php", "/info.php",
    "/.git/HEAD", "/.svn/entries", "/.env", "/.DS_Store",
    "/backup", "/backup.zip", "/backup.sql", "/backup.rar",
    "/wwwroot.zip", "/web.zip", "/code.zip", "/source.zip",
    "/robots.txt", "/sitemap.xml", "/crossdomain.xml",
    "/phpmyadmin", "/phpMyAdmin", "/mysql/admin",
    "/jenkins", "/jenkins/login", "/solr", "/solr/admin",
    "/nacos", "/nacos/v1/auth/login",
    "/wp-admin", "/wp-login.php", "/user/login",
    "/config", "/conf", "/configuration",
    "/test", "/debug", "/dev", "/staging",
    "/upload", "/uploads", "/file", "/files",
    "/static", "/assets", "/js", "/css", "/images",
    "/api-docs", "/v2/api-docs", "/v3/api-docs", "/graphql",
    "/.well-known/security.txt",
    "/server-status", "/server-info",
    "/remote/login", "/oauth/authorize",
    "/api/v1", "/api/admin", "/internal",
    "/web.config", "/WEB-INF/web.xml", "/WEB-INF/classes/",
]


class DirScanCollector(BaseCollector):
    def run_impl(self) -> str:
        domains = self.db.get_asset_values("domain")
        if not domains:
            domains = self.db.get_asset_values("subdomain")
        if not domains:
            domains = [self.target]

        # 先加载 vulns 字典（平台专属路径：tomcat/weblogic 等）
        vulns_path = self._cfg("directory_wordlist_vulns", "./data/directories_vulns.txt")
        vulns_extra = read_lines(vulns_path)

        # 默认字典：medium（9638），deep 模式用 large（45522）
        wordlist = self._cfg("directory_wordlist_medium", "./data/directories_medium.txt")
        if self._cfg("deep_scan", False) or self._cfg("deep", False):
            wordlist = self._cfg("directory_wordlist_large", "./data/directories_large.txt")

        found = 0

        for domain in domains[:30]:
            for scheme in ["http", "https"]:
                base_url = build_http_url(domain, scheme)
                resp = self.http_get(base_url)
                if not resp or resp.status_code >= 500:
                    continue

                # 第一步：总是扫快速敏感路径 + vulns 字典
                found += self._builtin_scan(base_url, SENSITIVE_PATHS + ["/" + p for p in vulns_extra[:500]])

                # 第二步：dirsearch 主字典扫描
                if tool_available("dirsearch"):
                    found += self._dirsearch(base_url, wordlist)

                break

        return f"扫描 {len(domains[:30])} 个域名, 发现 {found} 个路径"

    def _dirsearch(self, base_url: str, wordlist: str) -> int:
        dict_name = os.path.basename(wordlist)
        self.log(f"dirsearch {base_url} dict={dict_name}")
        out, err, rc = run_cmd_streaming([
            "dirsearch", "-u", base_url, "-w", wordlist,
            "--random-agent", "--quiet", "--no-color",
            "-e", "php,asp,aspx,jsp,do,action,html,json,xml,bak,zip,tar,gz,sql,old,txt",
            "--timeout", "10", "--max-time", "120",
            "--format", "plain"
        ], timeout=180)
        c = 0
        for line in out.splitlines():
            if line.strip():
                parts = line.strip().split()
                if parts and str(parts[-1]).isdigit():
                    self.save("url", line.strip(), {"source": "dirsearch"})
                    c += 1
        return c

    def _builtin_scan(self, base_url: str, paths: list[str]) -> int:
        c = 0
        seen = set()
        for path in paths:
            if path in seen:
                continue
            seen.add(path)
            url = base_url.rstrip("/") + (path if path.startswith("/") else "/" + path)
            resp = self.http_get(url)
            if resp and resp.status_code not in (404, 500, 502, 503):
                self.save("url", url, {
                    "status": resp.status_code,
                    "length": len(resp.text),
                })
                c += 1
        return c


if __name__ == "__main__":
    DirScanCollector.main()
