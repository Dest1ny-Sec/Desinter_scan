"""
⑱ 自动化漏洞扫描 — Nuclei 封装
- 自动根据发现的 CMS/框架匹配 Nuclei 模板
- 发现高危漏洞自动写入 DB
"""
import json
import os
import tempfile
from collectors.base import BaseCollector
from core.utils import log, run_cmd_streaming, tool_available


SEVERITY_WEIGHTS = {"critical": 10, "high": 8, "medium": 5, "low": 2, "info": 1}


class NucleiScanCollector(BaseCollector):
    def run_impl(self) -> str:

        if not tool_available("nuclei"):
            return "nuclei 未安装，跳过。安装：go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"

        # 收集目标 URL
        urls = self.db.get_asset_values("url")
        domains = self.db.get_asset_values("domain")
        if not domains:
            domains = self.db.get_asset_values("subdomain")
        ips = self.db.get_asset_values("ip")

        targets = set()
        for u in (urls or [])[:100]:
            targets.add(u)
        for d in (domains or [])[:50]:
            targets.add(f"https://{d}")
            targets.add(f"http://{d}")
        for ip in (ips or [])[:20]:
            targets.add(f"http://{ip}")

        if not targets:
            return "无可用目标"

        # 写入临时文件
        target_file = f"/tmp/{self.target}_nuclei_targets.txt"
        with open(target_file, "w") as f:
            for t in targets:
                f.write(t + "\n")

        # 智能模板选择：根据已识别的 CMS 匹配模板
        cms_tags = self._get_cms_tags()

        # 运行 nuclei
        critical_found = 0
        high_found = 0
        medium_found = 0

        severities = ["critical", "high", "medium"] if os.environ.get("NUCLEI_FULL") == "1" else ["critical", "high"]

        for severity in severities:
            tags_arg = ",".join(cms_tags) if cms_tags else ""
            cmd = [
                "nuclei", "-l", target_file,
                "-severity", severity,
                "-timeout", "15",
                "-concurrency", "20",
                "-silent",
                "-j",
                "-stats-interval", "60",
                "-no-color",
            ]
            if tags_arg:
                cmd += ["-tags", tags_arg]

            self.log(f"nuclei 扫描 {severity} 级别...")
            out, err, rc = run_cmd_streaming(cmd, timeout=300, label=f"nuclei-{severity}")

            for line in out.strip().split("\n"):
                line = line.strip()
                if not line:
                    continue
                try:
                    result = json.loads(line)
                except json.JSONDecodeError:
                    continue

                info = result.get("info", {})
                name = info.get("name", "Unknown")
                sev = info.get("severity", severity)
                matched = result.get("matched-at", result.get("host", ""))
                template_id = result.get("template-id", "")
                curl_cmd = result.get("curl-command", "")

                self.save("vuln", matched or template_id, {
                    "name": name,
                    "severity": sev,
                    "template": template_id,
                    "matched_at": matched,
                    "description": info.get("description", "")[:300],
                    "reference": info.get("reference", [])[:5],
                    "curl_command": str(curl_cmd)[:500],
                })

                if sev == "critical":
                    critical_found += 1
                elif sev == "high":
                    high_found += 1
                elif sev == "medium":
                    medium_found += 1

        os.remove(target_file)
        log(f"  [nuclei] Critical:{critical_found} High:{high_found} Medium:{medium_found}")

        return (f"扫描 {len(targets)} 个目标: "
                f"Critical {critical_found}, High {high_found}, Medium {medium_found}")

    def _get_cms_tags(self) -> list[str]:
        """根据 CMS 指纹结果推测 Nuclei 的 tags"""
        cms_entries = self.db.get_assets("cms")
        tags = set()
        cms_to_tag = {
            "wordpress": ["wordpress"],
            "tomcat": ["tomcat", "apache"],
            "nginx": ["nginx"],
            "apache": ["apache"],
            "iis": ["iis"],
            "spring": ["spring", "springboot"],
            "nacos": ["nacos"],
            "shiro": ["shiro"],
            "weblogic": ["weblogic"],
            "jenkins": ["jenkins"],
            "jira": ["jira", "atlassian"],
            "confluence": ["confluence"],
            "gitlab": ["gitlab"],
            "solr": ["solr", "apache"],
            "thinkphp": ["thinkphp"],
            "laravel": ["laravel", "php"],
        }

        for entry in cms_entries:
            extra = entry.get("extra", {})
            if isinstance(extra, str):
                try:
                    extra = json.loads(extra)
                except json.JSONDecodeError:
                    continue
            cms_name = extra.get("cms", "").lower()
            for name, t in cms_to_tag.items():
                if name in cms_name:
                    tags.update(t)

        return list(tags)[:10]


if __name__ == "__main__":
    NucleiScanCollector.main()
