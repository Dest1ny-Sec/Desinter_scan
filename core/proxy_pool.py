"""
代理池管理 — 自动获取、验证、轮换代理
- 从多个免费源拉取 SOCKS5/HTTP 代理
- 自动验证代理可用性
- 请求失败时自动切换代理
- 仅影响扫描器 httpx 客户端，不影响系统代理

环境变量：
  INTERSCAN_PROXY_ENABLE=1       启用代理轮换
  INTERSCAN_PROXY_MIN=10         最少可用代理数
  INTERSCAN_PROXY_TYPE=socks5    代理类型 (socks5/http)
"""
import re
import time
import random
import threading
import asyncio
from urllib.parse import urlparse

PROXY_SOURCES = [
    {
        "name": "socks-proxy.net",
        "url": "https://www.socks-proxy.net/",
        "pattern": r'<tr><td>(\d+\.\d+\.\d+\.\d+)</td><td>(\d+)</td>',
    },
    {
        "name": "sslproxies.org",
        "url": "https://www.sslproxies.org/",
        "pattern": r'<tr><td>(\d+\.\d+\.\d+\.\d+)</td><td>(\d+)</td>',
    },
    {
        "name": "free-proxy-list.net",
        "url": "https://free-proxy-list.net/",
        "pattern": r'<tr><td>(\d+\.\d+\.\d+\.\d+)</td><td>(\d+)</td>',
    },
    {
        "name": "proxyscrape.com",
        "url": "https://api.proxyscrape.com/v2/?request=getproxies&protocol=socks5&timeout=5000&country=all",
        "pattern": r'^(\d+\.\d+\.\d+\.\d+:\d+)$',
    },
]


class ProxyPool:
    """线程安全的代理池 — 自动获取、验证、轮换"""

    def __init__(
        self,
        proxy_type: str = "socks5",
        min_proxies: int = 10,
        validation_url: str = "https://httpbin.org/ip",
        validation_timeout: int = 8,
    ):
        self.proxy_type = proxy_type
        self.min_proxies = min_proxies
        self.validation_url = validation_url
        self.validation_timeout = validation_timeout
        self._lock = threading.Lock()
        self._proxies: list[dict] = []  # [{"url": "socks5://1.2.3.4:1080", "score": 0.9, "failures": 0, "last_used": 0}]
        self._idx = 0
        self._initialized = False

    def _fetch_raw_proxies(self) -> list[str]:
        """从免费源获取原始代理列表"""
        import requests
        proxies = set()
        for source in PROXY_SOURCES:
            try:
                resp = requests.get(
                    source["url"],
                    headers={"User-Agent": "Mozilla/5.0 (compatible; ProxyPool/1.0)"},
                    timeout=15,
                )
                if resp.status_code != 200:
                    continue
                matches = re.findall(source["pattern"], resp.text, re.MULTILINE)
                for m in matches:
                    if isinstance(m, tuple):
                        proxy = f"{m[0]}:{m[1]}"
                    else:
                        proxy = m
                    proxies.add(proxy.strip())
            except Exception:
                continue
        return list(proxies)

    async def _validate_one(
        self, proxy: str, sem: asyncio.Semaphore
    ) -> dict | None:
        """异步验证单个代理"""
        async with sem:
            import httpx
            proxy_url = f"{self.proxy_type}://{proxy}"
            try:
                async with httpx.AsyncClient(
                    proxy=proxy_url,
                    timeout=self.validation_timeout,
                    verify=False,
                ) as client:
                    resp = await client.get(self.validation_url)
                    if resp.status_code == 200:
                        latency = resp.elapsed.total_seconds()
                        return {
                            "url": proxy_url,
                            "score": 1.0,
                            "failures": 0,
                            "last_used": time.time(),
                            "latency": latency,
                        }
            except Exception:
                pass
        return None

    async def _validate_batch(self, proxies: list[str], concurrency: int = 50) -> list[dict]:
        """并发验证一批代理"""
        sem = asyncio.Semaphore(concurrency)
        tasks = [self._validate_one(p, sem) for p in proxies]
        results = await asyncio.gather(*tasks, return_exceptions=True)
        valid = [r for r in results if isinstance(r, dict)]
        valid.sort(key=lambda x: x.get("latency", 999))
        return valid

    def refresh(self) -> int:
        """拉取新代理、验证、加入池。返回新增可用数"""
        raw = self._fetch_raw_proxies()
        if not raw:
            return 0

        valid = asyncio.run(self._validate_batch(raw))
        with self._lock:
            before = len(self._proxies)
            existing_urls = {p["url"] for p in self._proxies}
            for v in valid:
                if v["url"] not in existing_urls:
                    self._proxies.append(v)
            after = len(self._proxies)
        return after - before

    def get(self) -> str | None:
        """获取一个可用代理（轮询）"""
        with self._lock:
            if not self._proxies:
                return None
            self._idx = (self._idx + 1) % len(self._proxies)
            proxy = self._proxies[self._idx]
            proxy["last_used"] = time.time()
            return proxy["url"]

    def mark_failure(self, proxy_url: str):
        """标记代理失败，失败太多次则移除"""
        with self._lock:
            for p in list(self._proxies):  # 遍历副本，允许修改原列表
                if p["url"] == proxy_url:
                    p["failures"] += 1
                    p["score"] *= 0.5
                    if p["failures"] >= 3:
                        self._proxies.remove(p)
                    break

    def mark_success(self, proxy_url: str):
        """标记代理成功"""
        with self._lock:
            for p in self._proxies:
                if p["url"] == proxy_url:
                    p["failures"] = 0
                    p["score"] = min(1.0, p["score"] + 0.1)
                    break

    def ensure_pool(self):
        """确保代理池有足够的可用代理"""
        with self._lock:
            count = len(self._proxies)
        if count < self.min_proxies:
            added = self.refresh()
            if added:
                from core.utils import log
                log(f"  [ProxyPool] 新增 {added} 个可用代理，池内共 {count + added} 个")

    def __len__(self):
        return len(self._proxies)


# 全局单例
_pool: ProxyPool | None = None


def get_proxy_pool() -> ProxyPool | None:
    """获取全局代理池（需先 init）"""
    return _pool


def init_proxy_pool(
    enable: bool = False,
    proxy_type: str = "socks5",
    min_proxies: int = 10,
) -> ProxyPool | None:
    """初始化代理池"""
    global _pool
    if not enable:
        _pool = None
        return None
    _pool = ProxyPool(proxy_type=proxy_type, min_proxies=min_proxies)
    _pool.refresh()
    return _pool
