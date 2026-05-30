"""
⑯ HTTP 批量探测 + Title 提取 + 指纹快速聚类
输入：大量子域名
输出：每个 URL 的状态码、Title、Server、Content-Length、响应哈希
用途：200 个子域名 10 秒内完成，立即判断哪些值得深入
"""
import re
import asyncio
import hashlib
from urllib.parse import urlparse
from collectors.base import BaseCollector
from core.async_http import AsyncHTTP
from core.utils import log


class HttpProbeCollector(BaseCollector):
    """
    批量 HTTP 探测 — 同时试 HTTP/HTTPS，收集 Title 和响应指纹
    结果按状态码和响应哈希聚类，帮助快速发现有趣的系统
    """

    def run_impl(self) -> str:
        domains = self.db.get_asset_values("domain")
        if not domains:
            domains = self.db.get_asset_values("subdomain")
        if not domains:
            domains = [self.target]

        # 构建探测 URL 列表（每个域名试 https 和 http）
        urls = []
        for d in domains[:300]:
            urls.append(f"https://{d}")
            urls.append(f"http://{d}")

        log(f"  探测 {len(domains[:300])} 个域名, {len(urls)} 个 URL...")

        results = asyncio.run(self._probe_all(urls))

        # 分析结果
        alive = [r for r in results if r and r["status"] != 0]
        by_status = {}
        for r in alive:
            s = r["status"]
            by_status.setdefault(s, []).append(r)

        # 聚类：按响应体哈希分组（同源系统）
        clusters = {}
        for r in alive:
            h = r.get("body_hash", "")
            if h:
                clusters.setdefault(h, []).append(r)

        # 写入数据库
        for r in alive:
            url = r["url"]
            parsed = urlparse(url)
            domain = parsed.hostname or ""
            self.save("url", url, {
                "status": r["status"],
                "title": r.get("title", ""),
                "server": r.get("server", ""),
                "content_length": r.get("content_length", 0),
                "body_hash": r.get("body_hash", ""),
                "content_type": r.get("content_type", ""),
            })

        # 标记值得关注的目标
        interesting = 0
        for r in alive:
            title = r.get("title", "").lower()
            url_upper = r["url"].upper()
            # 后台/管理/开发系统
            keywords = ["admin", "管理", "后台", "dashboard", "login", "登录",
                        "console", "swagger", "api", "jenkins", "nacos", "druid",
                        "监控", "actuator", "test", "dev"]
            if any(k in title or k in url_upper for k in keywords):
                self.save("interesting", r["url"], {
                    "reason": f"title/keyword match",
                    "title": r.get("title", ""),
                    "status": r["status"],
                })
                interesting += 1

        summary_parts = [f"{len(alive)} 个存活"]
        if by_status:
            top_statuses = sorted(by_status.items(), key=lambda x: -len(x[1]))[:5]
            summary_parts.append(", ".join(f"{s}:{len(v)}" for s, v in top_statuses))
        if clusters:
            summary_parts.append(f"{len(clusters)} 个聚类")
        summary_parts.append(f"{interesting} 个值得关注")

        return " | ".join(summary_parts)

    async def _probe_all(self, urls: list[str]) -> list[dict]:
        http = AsyncHTTP(concurrency=50, timeout=8, retry=1)
        sem = asyncio.Semaphore(50)

        async def probe(url: str) -> dict | None:
            async with sem:
                for attempt in range(2):
                    try:
                        resp = await http.get(url)
                        if resp is None:
                            return {"url": url, "status": 0}
                        body = resp.text[:20000] if resp.text else ""
                        return {
                            "url": str(resp.url),
                            "status": resp.status_code,
                            "title": self._extract_title(body),
                            "server": resp.headers.get("Server", ""),
                            "content_type": resp.headers.get("Content-Type", ""),
                            "content_length": len(resp.text) if resp.text else 0,
                            "body_hash": hashlib.md5(body[:5000].encode("utf-8", errors="replace")).hexdigest() if body else "",
                            "redirect_chain": [str(h.url) for h in resp.history],
                            "headers": {k: str(v)[:100] for k, v in resp.headers.items()},
                        }
                    except Exception:
                        if attempt == 0:
                            await asyncio.sleep(0.5)
                        continue
                return {"url": url, "status": 0}

        tasks = [probe(u) for u in urls]
        results = await asyncio.gather(*tasks)
        await http.close()
        return results

    @staticmethod
    def _extract_title(html: str) -> str:
        m = re.search(r'<title[^>]*>(.*?)</title>', html, re.IGNORECASE | re.DOTALL)
        if m:
            return m.group(1).strip().replace("\n", " ")[:200]
        return ""


if __name__ == "__main__":
    HttpProbeCollector.main()
