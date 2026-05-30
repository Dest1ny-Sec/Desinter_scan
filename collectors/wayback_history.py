"""
⑰ Wayback Machine 历史 URL 提取
查询 Internet Archive Wayback Machine CDX API
发现已被删除的历史页面、隐藏参数、过时接口
"""
import json
import re
from urllib.parse import urlparse, parse_qs
from collections import Counter
from collectors.base import BaseCollector
from core.utils import log, extract_root_domain


class WaybackHistoryCollector(BaseCollector):
    """Wayback Machine 历史快照 — 发现隐藏路径、过时 API、泄露参数"""

    def run_impl(self) -> str:
        domains = self.db.get_asset_values("domain")
        if not domains:
            domains = self.db.get_asset_values("subdomain")
        if not domains:
            domains = [self.target]

        # Extract root domains to query wayback (e.g. hust.edu.cn from www.hust.edu.cn)
        roots = set()
        for d in domains:
            roots.add(extract_root_domain(d))
        if not roots:
            roots = {extract_root_domain(self.target)}

        all_urls: set[str] = set()
        new_assets = 0
        param_counter: Counter = Counter()
        path_counter: Counter = Counter()

        for root in list(roots)[:5]:
            self.log(f"查询 CDX: *.{root}")
            urls = self._query_cdx(root)
            all_urls.update(urls)

            for url in urls:
                parsed = urlparse(url)
                path = parsed.path
                params = parsed.query

                if path and path != "/":
                    path_counter[path] += 1

                if params:
                    for k in parse_qs(params).keys():
                        param_counter[k] += 1

        # 写入数据库
        interesting_exts = {".php", ".asp", ".aspx", ".jsp", ".do", ".action",
                            ".json", ".xml", ".yaml", ".yml", ".env", ".bak",
                            ".sql", ".tar", ".gz", ".zip", ".log", ".conf"}

        for url in all_urls:
            url_lower = url.lower()
            is_interesting = any(ext in url_lower for ext in interesting_exts) or \
                             any(k in url_lower for k in ["admin", "api", "test", "dev", "backup", "old", "debug"])

            asset_type = "wayback_url" if not is_interesting else "wayback_interesting"
            if self.save(asset_type, url, {"source": "wayback_machine"}):
                new_assets += 1

        # 标记高频参数 — 可能是敏感参数
        top_params = param_counter.most_common(20)
        sensitive_params = [k for k, v in top_params if
                            any(s in k.lower() for s in ["id", "user", "token", "key", "auth", "admin", "file",
                                                         "path", "redirect", "url", "callback", "jsonp", "debug"])]
        if sensitive_params:
            self.save("wayback_params", ",".join(sensitive_params[:15]), {
                "top_params": dict(top_params[:20]),
                "source": "wayback_machine",
            })

        # 高频路径
        top_paths = path_counter.most_common(30)
        for path, count in top_paths:
            if count >= 3:
                self.save("wayback_path", path, {
                    "frequency": count,
                    "source": "wayback_machine",
                })

        return (f"{len(all_urls)} 历史URL, "
                f"{len(param_counter)} 参数类型, "
                f"{len(sensitive_params)} 敏感参数, "
                f"新增 {new_assets}")

    def _query_cdx(self, domain: str, limit: int = 5000) -> list[str]:
        """查询 Wayback CDX API"""
        urls: list[str] = []
        cdx_url = (
            f"https://web.archive.org/cdx/search/cdx"
            f"?url=*.{domain}/*"
            f"&output=json"
            f"&fl=original"
            f"&filter=statuscode:200"
            f"&filter=mimetype:text/html"
            f"&collapse=urlkey"
            f"&limit={limit}"
        )

        try:
            resp = self.http_get(cdx_url, timeout=30)
            if not resp or resp.status_code != 200:
                return urls

            data = resp.json()
            if not isinstance(data, list) or len(data) < 2:
                return urls

            for row in data[1:]:
                if row and row[0]:
                    url = row[0]
                    if url.startswith("http"):
                        urls.append(url[:500])
        except Exception:
            pass

        # 同时查询 snapshots 数量
        try:
            count_url = f"https://web.archive.org/web/timemap/json?url={domain}&matchType=prefix&limit=10000"
            resp = self.http_get(count_url, timeout=20)
            if resp and resp.status_code == 200:
                try:
                    snapshots = resp.json()
                    if isinstance(snapshots, list):
                        for snap in snapshots[:1000]:
                            url = snap[2] if len(snap) > 2 else ""
                            if url and url.startswith("http") and url not in urls:
                                urls.append(url[:500])
                except (json.JSONDecodeError, IndexError):
                    pass
        except Exception:
            pass

        return urls[:limit]


if __name__ == "__main__":
    WaybackHistoryCollector.main()
