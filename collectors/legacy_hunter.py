"""
㉓ 老旧服务猎人 (Legacy Hunter) — 系统性检测过时/废弃服务

核心思路（源自 SRC 挖洞最佳实践）：
1. Wayback 历史页面中的过期框架指纹
2. 当前 404 但历史存在的端点 → 尝试常见备份后缀
3. EOL 技术栈自动标记
4. 边缘/老旧业务的漏洞优先级提升
"""
import re
import json
import hashlib
from urllib.parse import urlparse, urljoin
from collections import Counter
from collectors.base import BaseCollector
from core.utils import build_http_url


# ======================== 过期框架指纹库 ========================

# 每个指纹: (pattern, cve_ref, severity, description)
FRAMEWORK_FINGERPRINTS = {
    # Apache Struts (CVSS 9.8+ RCE history)
    "struts": [
        (r'struts2?[-_]?core', "CVE-2017-5638", "critical", "Apache Struts2 已确认 — 存在多个 RCE (S2-045/046/048/057)"),
        (r'\.action[?/]|\.do[?/]', "STRUTS-EXT", "high", "Struts 经典后缀 .action/.do — 可能存在旧版本"),
        (r'struts2?[-_]?showcase', "STRUTS-SHOWCASE", "high", "Struts Showcase 示例应用 — 暴露内部路径"),
    ],
    # Axis / Axis2
    "axis": [
        (r'/axis2?/services/', "AXIS-SERVICES", "high", "Apache Axis Web Service — 可能存在任意 SOAP 调用"),
        (r'/axis2?/admin/', "AXIS-ADMIN", "critical", "Axis Admin 面板 — 默认密码 axis/axis123"),
        (r'/services/([A-Z][a-zA-Z0-9]+)\?wsdl', "AXIS-WSDL", "medium", "Axis WSDL 暴露 — 可列所有接口"),
    ],
    # WebLogic
    "weblogic": [
        (r'/console/login/LoginForm\.jsp', "CVE-2020-14882", "critical", "WebLogic Console 登录 — 存在多个 RCE"),
        (r'/wls-wsat/', "CVE-2017-10271", "critical", "WebLogic WSAT — RCE 利用点"),
        (r'/bea_wls_', "WEBLOGIC-LEAK", "high", "WebLogic 内部路径泄露"),
        (r'weblogic\.xml', "WEBLOGIC-DD", "high", "WebLogic 部署描述符暴露"),
    ],
    # JBoss / WildFly
    "jboss": [
        (r'/jmx-console/', "JBOSS-JMX", "critical", "JBoss JMX Console — 未授权 RCE 入口"),
        (r'/web-console/', "JBOSS-WEB", "high", "JBoss Web Console — 管理面板"),
        (r'/invoker/JMXInvokerServlet', "CVE-2017-12149", "critical", "JBoss JMXInvoker — 反序列化 RCE"),
        (r'/invoker/readonly', "JBOSS-READONLY", "high", "JBoss Invoker — 信息泄露"),
    ],
    # Tomcat
    "tomcat": [
        (r'/manager/html', "TOMCAT-MANAGER", "high", "Tomcat Manager — 可能弱密码 tomcat/tomcat"),
        (r'/host-manager/html', "TOMCAT-HOST", "high", "Tomcat Host Manager"),
        (r'Apache Tomcat/([0-9.]+)', "TOMCAT-VERSION", "medium", "Tomcat 版本暴露"),
        (r'/examples/servlets/', "TOMCAT-EXAMPLES", "low", "Tomcat 示例应用 — 可能泄露路径"),
    ],
    # PHP 遗留
    "php_legacy": [
        (r'/phpinfo\.php', "PHP-INFO", "high", "phpinfo() 暴露 — 泄露服务器配置/模块/路径"),
        (r'/phpmyadmin/', "PHPMYADMIN", "high", "phpMyAdmin — SQL 管理入口"),
        (r'/phpMyAdmin/', "PHPMYADMIN", "high", "phpMyAdmin — SQL 管理入口"),
        (r'X-Powered-By: PHP/([0-4]\.[0-9]+)', "PHP-EOL", "high", "PHP 过期版本 < 5.x"),
        (r'X-Powered-By: PHP/(5\.[0-5])', "PHP-OLD", "high", "PHP 旧版本 5.0-5.5 EOL"),
    ],
    # ASP/ASPX 遗留
    "asp_legacy": [
        (r'\.asp\?', "ASP-CLASSIC", "medium", "经典 ASP — 多已无人维护"),
        (r'__VIEWSTATE', "ASPX-VIEWSTATE", "medium", "ASP.NET ViewState — 可能启用调试模式"),
        (r'/elmah\.axd', "ELMAH", "high", "ELMAH 错误日志暴露"),
        (r'/trace\.axd', "TRACE-AXD", "high", "ASP.NET Trace 调试页面"),
    ],
    # 泛微 OA
    "weaver_oa": [
        (r'/eoffice/', "WEAVER-EOFFICE", "high", "泛微 E-Office — 多个文件上传/任意读取漏洞"),
        (r'/weaver/', "WEAVER-OA", "high", "泛微 OA — Bsh RCE / SQL 注入"),
        (r'/ecology/', "WEAVER-ECOLOGY", "high", "泛微 Ecology — 工作流 SQL 注入"),
    ],
    # 其他国产 OA/CMS
    "cn_cms": [
        (r'/seeyon/', "SEEYON-OA", "high", "致远 OA — 多个 RCE (CNVD-2020-62422)"),
        (r'/yyoa/', "SEEYON-YYOA", "high", "致远 OA 移动端"),
        (r'/tplus/', "CHANJET-TPLUS", "high", "畅捷通 T+ — 反序列化 RCE"),
        (r'/landray/', "LANDRAY-OA", "high", "蓝凌 OA — 多个漏洞"),
        (r'/finereport/', "FINEREPORT", "high", "FineReport — 多个 SSRF/RCE"),
    ],
    # Git 泄露
    "git_leaks": [
        (r'/\.git/HEAD', "GIT-LEAK", "critical", ".git 目录暴露 — 源码可恢复"),
        (r'/\.svn/entries', "SVN-LEAK", "critical", ".svn 目录暴露 — 源码可恢复"),
        (r'/\.DS_Store', "DS-STORE", "medium", ".DS_Store — Mac 目录结构泄露"),
    ],
    # 配置文件
    "config_leaks": [
        (r'/\.env$', "ENV-LEAK", "critical", ".env 文件 — 可能含数据库密码"),
        (r'/web\.config$', "WEBCONFIG-LEAK", "high", "web.config 暴露 — IIS 配置泄露"),
        (r'/WEB-INF/web\.xml$', "WEBXML-LEAK", "high", "web.xml 暴露 — Java 配置/路由泄露"),
        (r'/wp-config\.php$', "WPCONFIG-LEAK", "critical", "wp-config.php — WordPress 数据库密码"),
        (r'/config\.yml$', "CONFIG-YML", "high", "配置文件泄露"),
    ],
}

# 备份文件后缀
BACKUP_SUFFIXES = [".bak", ".old", ".backup", ".swp", "~", ".orig", ".save", ".1", ".tmp", ".tar.gz", ".zip"]

# 版本暴露头
VERSION_HEADERS = [
    "X-Powered-By", "Server", "X-AspNet-Version", "X-AspNetMvc-Version",
    "X-Generator", "X-Drupal-Cache", "X-Drupal-Dynamic-Cache"
]


class LegacyHunterCollector(BaseCollector):
    """从 wayback 和当前响应中挖掘老旧/废弃服务的漏洞"""

    def run_impl(self) -> str:
        findings = 0

        # 1. 从 wayback URL 中找过期框架
        findings += self._hunt_wayback()

        # 2. 检查历史端点是否还在 → 不在就尝试备份后缀
        findings += self._hunt_dead_endpoints()

        # 3. 扫描当前活着的站点头/源码中的版本信息
        findings += self._hunt_version_leaks()

        return f"发现 {findings} 条老旧/过期服务线索"

    # ======================== 1. Wayback 指纹匹配 ========================

    def _hunt_wayback(self) -> int:
        """从 wayback URL + wayback_interesting 中匹配过期框架"""
        c = 0
        urls = set()

        # 拿 wayback 历史 URL
        wb_urls = self.db.get_asset_values("wayback_url")
        if wb_urls:
            urls.update(wb_urls)

        wb_int = self.db.get_asset_values("wayback_interesting")
        if wb_int:
            urls.update(wb_int)

        if not urls:
            self.log("无 wayback 数据，跳过")
            return 0

        # 用 wayback path 做更精确匹配
        # 对每个指纹框架扫描
        for framework, patterns in FRAMEWORK_FINGERPRINTS.items():
            for pattern, cve_id, severity, desc in patterns:
                matched = []
                for url in list(urls)[:3000]:  # 取样 3000
                    if re.search(pattern, url, re.IGNORECASE):
                        matched.append(url)
                        if len(matched) >= 5:
                            break
                if matched:
                    self.save("vulnerable", matched[0], {
                        "type": "legacy_framework",
                        "framework": framework,
                        "cve_ref": cve_id,
                        "severity": severity,
                        "description": desc,
                        "evidence_urls": matched[:3],
                        "match_count": len(matched)
                    })
                    c += 1
                    self.log(f"  [{severity.upper()}] {framework}/{cve_id} — {len(matched)} hits")

        return c

    # ======================== 2. 死端点 + 备份 ========================

    def _hunt_dead_endpoints(self) -> int:
        """wayback 有但当前 404/500 的端点 → 尝试备份后缀"""
        c = 0

        urls = self.db.get_asset_values("url")
        wb_urls = self.db.get_asset_values("wayback_url")

        if not urls or not wb_urls:
            return 0

        # 拿到当前 404 的 URL 路径
        dead_paths = set()
        for u in urls:
            extra_raw = None
            # 需要从 raw DB 查 extra
            try:
                import sqlite3
                db_path = self.db.db_path
                conn = sqlite3.connect(db_path)
                row = conn.execute(
                    "SELECT extra FROM assets WHERE asset_value = ? AND asset_type = 'url'",
                    (u,)
                ).fetchone()
                conn.close()
                if row and row[0]:
                    extra = json.loads(row[0])
                    status = extra.get("status", 0)
                    if status in [404, 500, 503]:
                        dead_paths.add(urlparse(u).path)
            except Exception:
                continue

        if not dead_paths:
            return 0

        # 看 wayback 里哪些 URL 的路径匹配死路径
        for wb_url in wb_urls[:2000]:
            wb_path = urlparse(wb_url).path
            if wb_path in dead_paths or wb_path.startswith(tuple(dead_paths)):
                # 构造备份 URL
                base = wb_url.replace("http:", "https:")
                for suffix in BACKUP_SUFFIXES:
                    test_url = base.rstrip("/") + suffix
                    self.save("interesting", test_url, {
                        "reason": "dead_endpoint_backup",
                        "original_wayback": wb_url,
                        "backup_suffix": suffix
                    })
                    c += 1
                    if c >= 100:
                        break
            if c >= 100:
                break

        if c > 0:
            self.log(f"  生成 {c} 个备份文件探测目标")

        return c

    # ======================== 3. 版本泄露检测 ========================

    def _hunt_version_leaks(self) -> int:
        """检查当前活跃站点的版本头 + 页面中的版本信息"""
        c = 0
        domains = self.db.get_asset_values("domain")
        if not domains:
            domains = self.db.get_asset_values("subdomain")
        if not domains:
            domains = [self.target]

        checked = set()

        for domain in (domains or [])[:30]:
            url = build_http_url(domain, "https")
            if url in checked:
                continue
            checked.add(url)

            resp = self.http_get(url)
            if not resp:
                continue

            # 检查响应头
            for header in VERSION_HEADERS:
                val = resp.headers.get(header, "")
                if val:
                    self.save("tech_header", domain, {
                        "headers": {header: val},
                        "source": "legacy_hunter"
                    })
                    c += 1

                    # 判断是否过期版本
                    for fw, patterns in FRAMEWORK_FINGERPRINTS.items():
                        for pattern, cve_id, severity, desc in patterns:
                            if re.search(pattern, str(resp.headers), re.IGNORECASE):
                                self.save("vulnerable", url, {
                                    "type": "eol_version",
                                    "framework": fw,
                                    "cve_ref": cve_id,
                                    "severity": severity,
                                    "description": f"{desc} (via header: {val})",
                                    "header": val
                                })
                                c += 1

            # 检查 meta generator
            body = resp.text[:10000] if resp.text else ""
            meta_gen = re.findall(r'<meta[^>]+generator[^>]+content="([^"]+)"', body, re.IGNORECASE)
            for gen in meta_gen[:3]:
                self.save("tech_header", domain, {
                    "meta_generator": gen,
                    "source": "legacy_hunter"
                })
                c += 1

        return c


if __name__ == "__main__":
    LegacyHunterCollector.main()
