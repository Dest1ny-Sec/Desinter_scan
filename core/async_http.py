"""
异步 HTTP 客户端 — 连接池、重试、代理池轮换、UA 轮换、jitter
供所有 Collector 共用
"""
import asyncio
import os
import random
import httpx
from typing import Optional

USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:126.0) Gecko/20100101 Firefox/126.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4.1 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Mobile Safari/537.36",
]


class AsyncHTTP:
    """异步 HTTP 客户端 — 支持代理池轮换"""

    _client: httpx.AsyncClient | None = None
    _proxy_pool = None  # 延迟初始化

    def __init__(
        self,
        concurrency: int = 50,
        timeout: int = 10,
        retry: int = 3,
        proxy: str | None = None,
    ):
        self.concurrency = concurrency
        self.timeout = timeout
        self.retry = retry
        self.proxy = proxy or os.environ.get("HTTPS_PROXY") or os.environ.get("HTTP_PROXY")
        self._semaphore = asyncio.Semaphore(concurrency)
        self._stats = {"success": 0, "fail": 0, "total": 0}
        self._consecutive_errors = 0

    @classmethod
    def _get_proxy_pool(cls):
        """延迟加载代理池"""
        if cls._proxy_pool is None:
            try:
                from core.proxy_pool import get_proxy_pool
                cls._proxy_pool = get_proxy_pool()
            except Exception:
                pass
        return cls._proxy_pool

    async def _get_client(self, proxy_override: str | None = None) -> httpx.AsyncClient:
        """获取客户端，支持代理覆写"""
        actual_proxy = proxy_override or self.proxy
        if self._client is None or self._client.is_closed:
            limits = httpx.Limits(
                max_keepalive_connections=20,
                max_connections=self.concurrency,
                keepalive_expiry=30,
            )
            self._client = httpx.AsyncClient(
                timeout=httpx.Timeout(self.timeout),
                limits=limits,
                follow_redirects=True,
                verify=False,
                proxy=actual_proxy,
            )
        return self._client

    async def close(self):
        if self._client and not self._client.is_closed:
            await self._client.aclose()

    def _random_ua(self) -> str:
        return random.choice(USER_AGENTS)

    def _next_proxy(self) -> str | None:
        """获取下一个可用代理"""
        pool = self._get_proxy_pool()
        if pool:
            return pool.get()
        return self.proxy

    def _mark_fail(self, proxy_url: str | None):
        pool = self._get_proxy_pool()
        if proxy_url and pool:
            pool.mark_failure(proxy_url)

    def _mark_ok(self, proxy_url: str | None):
        pool = self._get_proxy_pool()
        if proxy_url and pool:
            pool.mark_success(proxy_url)

    async def get(self, url: str, **kwargs) -> httpx.Response | None:
        """带重试 + 代理轮换的异步 GET"""
        self._stats["total"] += 1
        async with self._semaphore:
            proxy_url = self._next_proxy()
            for attempt in range(self.retry):
                try:
                    client = await self._get_client(proxy_url)
                    headers = kwargs.pop("headers", {})
                    if "User-Agent" not in headers:
                        headers["User-Agent"] = self._random_ua()
                    resp = await client.get(url, headers=headers, **kwargs)
                    self._stats["success"] += 1
                    self._consecutive_errors = 0
                    self._mark_ok(proxy_url)
                    return resp
                except (httpx.TimeoutException, httpx.ConnectError,
                        httpx.RemoteProtocolError, httpx.ReadError) as e:
                    if attempt < self.retry - 1:
                        # jitter 退避
                        jitter = random.uniform(0, 0.5)
                        wait = min(1.5 ** attempt + jitter, 10)
                        # 拉取请求失败换代理
                        if attempt >= 1:
                            self._mark_fail(proxy_url)
                            proxy_url = self._next_proxy()
                        await asyncio.sleep(wait)
                    else:
                        self._consecutive_errors += 1
                        self._stats["fail"] += 1
                        self._mark_fail(proxy_url)
                except Exception:
                    self._stats["fail"] += 1
                    return None
        return None

    async def probe_url(self, url: str, timeout: int | None = None) -> dict | None:
        """探测单个 URL，返回基本信息"""
        try:
            client = await self._get_client()
            t = timeout or self.timeout
            resp = await client.get(
                url,
                headers={"User-Agent": self._random_ua()},
                timeout=httpx.Timeout(t),
                follow_redirects=True,
            )
            return {
                "url": str(resp.url),
                "status": resp.status_code,
                "title": self._extract_title(resp.text[:5000]),
                "server": resp.headers.get("Server", ""),
                "content_type": resp.headers.get("Content-Type", ""),
                "content_length": len(resp.text),
                "headers": dict(resp.headers),
                "redirect_chain": [str(h.url) for h in resp.history],
            }
        except Exception:
            return None

    async def probe_batch(self, urls: list[str], timeout: int | None = None) -> list[dict]:
        """批量探测 URL，并发"""
        tasks = [self.probe_url(u, timeout) for u in urls]
        results = await asyncio.gather(*tasks, return_exceptions=True)
        return [r for r in results if isinstance(r, dict) and r is not None]

    async def fetch_js(self, url: str) -> str | None:
        resp = await self.get(url)
        if resp and resp.status_code == 200:
            return resp.text[:100000]
        return None

    @staticmethod
    def _extract_title(html: str) -> str:
        import re
        m = re.search(r'<title[^>]*>(.*?)</title>', html, re.IGNORECASE | re.DOTALL)
        if m:
            return m.group(1).strip()[:200]
        return ""

    @property
    def stats(self) -> dict:
        return dict(self._stats)


# 全局单例
_global_async_http: AsyncHTTP | None = None


def get_async_http(**kwargs) -> AsyncHTTP:
    global _global_async_http
    if _global_async_http is None:
        _global_async_http = AsyncHTTP(**kwargs)
    return _global_async_http
