import argparse
import sys
import os
import time
import json
import random
import traceback
from core.db import Database
from core.utils import log, print_result, tool_available, random_ua
import httpx


# 需要立即告警的资产类型和关键词
CRITICAL_ALERT_PATTERNS = [
    ("vulnerable", "redis_unauth", "Redis 未授权访问"),
    ("vulnerable", "docker_unauth", "Docker API 未授权"),
    ("vulnerable", "mongodb_unauth", "MongoDB 未授权"),
    ("vulnerable", "es_unauth", "Elasticsearch 未授权"),
    ("leak", ".git", ".git 源码泄露"),
    ("cloud", "public_bucket", "公开云存储 Bucket"),
    ("leak", "js_secret", "JS 中硬编码密钥"),
    ("vulnerable", "critical", "Critical 级别漏洞"),
]


class BaseCollector:
    """所有 Collector 的基类 — 增量输出、实时告警、频率控制、代理轮换"""

    def __init__(self, target: str, db_path: str, config: dict | None = None,
                 console=None):
        self.target = target
        self.db_path = db_path
        self.db = Database(db_path, target)
        if config is None:
            config = self._load_config_yaml()
        self.config = config or {}
        cls_name = self.__class__.__name__
        if cls_name.endswith("Collector"):
            self.agent_name = cls_name[:-9].lower()
        else:
            self.agent_name = cls_name.lower()
        self._http: httpx.Client | None = None
        self.start_time = time.time()
        self._alerts: list[dict] = []
        self._new_count = 0
        self._console = console  # TerminalUI 实例（可选）

        # 频率控制
        self._last_request_time = 0.0
        self._consecutive_errors = 0
        self._min_delay = float(self._cfg("min_request_delay", 0.1))
        self._jitter_max = float(self._cfg("jitter_max", 0.5))
        self._backoff_base = float(self._cfg("backoff_base", 2.0))

        # 域名熔断：连续失败 N 次后跳过该域名所有后续请求
        self._domain_errors: dict[str, int] = {}
        self._dead_domains: set[str] = set()
        self._circuit_breaker_threshold = 3

    @staticmethod
    def _load_config_yaml() -> dict:
        """加载 config.yaml 并展平为一级字典"""
        import yaml
        import os
        config_path = os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "config.yaml"
        )
        if not os.path.exists(config_path):
            return {}
        try:
            with open(config_path) as f:
                raw = yaml.safe_load(f) or {}
        except Exception:
            return {}
        flat: dict = {}
        def _flatten(d, prefix=""):
            if isinstance(d, dict):
                for k, v in d.items():
                    new_key = f"{prefix}.{k}" if prefix else k
                    if isinstance(v, dict) and not isinstance(v, (list, tuple)):
                        _flatten(v, new_key)
                    else:
                        flat[new_key] = v if v is not True else True
                for k, v in d.items():
                    flat[k] = v
        _flatten(raw)
        return flat

    @property
    def http(self) -> httpx.Client:
        if self._http is None:
            self._http = httpx.Client(
                timeout=httpx.Timeout(connect=3.0, read=5.0, write=3.0, pool=2.0),
                headers={"User-Agent": random_ua()},
                follow_redirects=True,
                verify=False,
            )
        return self._http

    def _cfg(self, key: str, default=None):
        env_key = f"INTERSCAN_{key.upper()}"
        return self.config.get(key) or os.environ.get(env_key) or default

    def _rate_limit(self):
        """请求前调用，jitter + 指数退避"""
        now = time.time()
        elapsed = now - self._last_request_time
        if elapsed < self._min_delay:
            jitter = random.uniform(0, self._jitter_max)
            delay = self._min_delay - elapsed + jitter
            if self._consecutive_errors > 0:
                backoff = self._backoff_base ** self._consecutive_errors
                delay = min(delay * backoff, 30.0)
            time.sleep(delay)
        self._last_request_time = time.time()

    def run(self):
        if self.db.agent_finished(self.agent_name):
            if self._console:
                self._console.collector_done(self.agent_name, "skipped", 0, "已完成", 0)
            else:
                log(f"[SKIP] {self.agent_name} 已完成，跳过")
            print_result("skipped", agent=self.agent_name, reason="already_finished")
            return

        self.db.log_start(self.agent_name)
        if self._console:
            self._console.collector_start(self.agent_name, "", "")
        else:
            log(f"[START] {self.agent_name}")

        try:
            summary = self.run_impl()
            elapsed = round(time.time() - self.start_time, 1)
            self.db.log_finish(self.agent_name, "success", summary)
            if self._console:
                self._console.collector_done(self.agent_name, "ok", elapsed, summary, self._new_count)
            else:
                log(f"[DONE] {self.agent_name} ({elapsed}s) - {summary}")

            for alert in self._alerts:
                sev = alert.get("severity", "high").upper()
                desc = alert.get("description", "")
                asset = alert.get("asset", "")
                if self._console:
                    self._console.alert(alert)
                log(f"  {'★' * 3} [{sev}] {asset} — {desc}")

            print_result("ok", agent=self.agent_name, summary=summary, elapsed=elapsed,
                         new_assets=self._new_count, alerts=self._alerts)
        except Exception as e:
            self.db.log_finish(self.agent_name, "failed", str(e))
            if self._console:
                self._console.collector_done(self.agent_name, "failed", round(time.time() - self.start_time, 1),
                                             str(e)[:80], 0)
            else:
                log(f"[FAIL] {self.agent_name}: {e}")
            traceback.print_exc(file=sys.stderr)
            print_result("error", agent=self.agent_name, error=str(e))

    def run_impl(self) -> str:
        raise NotImplementedError

    def save(self, asset_type: str, value: str, extra: dict | None = None) -> bool:
        is_new = self.db.save_asset(asset_type, value, self.agent_name, extra)
        if is_new:
            self._new_count += 1
            self._check_alert(asset_type, value, extra or {})
        return is_new

    def save_batch(self, rows: list[tuple]) -> int:
        return self.db.save_assets_batch(
            [(t, v, self.agent_name, e) for t, v, e in rows]
        )

    def _check_alert(self, asset_type: str, value: str, extra: dict):
        extra_str = json.dumps(extra, ensure_ascii=False).lower()
        for check_type, check_keyword, alert_desc in CRITICAL_ALERT_PATTERNS:
            if asset_type == check_type and check_keyword in extra_str:
                alert = {
                    "asset": value[:120],
                    "type": asset_type,
                    "severity": "critical" if "unauth" in check_keyword or "secret" in check_keyword else "high",
                    "description": alert_desc,
                    "agent": self.agent_name,
                }
                self._alerts.append(alert)
                break

    def is_domain_dead(self, domain: str) -> bool:
        """检查域名是否已被熔断"""
        return domain in self._dead_domains

    def _mark_domain_error(self, domain: str):
        self._domain_errors[domain] = self._domain_errors.get(domain, 0) + 1
        if self._domain_errors[domain] >= self._circuit_breaker_threshold:
            self._dead_domains.add(domain)

    def http_get(self, url: str, **kwargs) -> httpx.Response | None:
        """带频率控制 + 代理轮换 + 域名熔断的 HTTP GET"""
        from urllib.parse import urlparse
        domain = urlparse(url).hostname or ""

        # 熔断检查
        if domain and domain in self._dead_domains:
            return None

        self._rate_limit()

        pool = None
        try:
            from core.proxy_pool import get_proxy_pool
            pool = get_proxy_pool()
        except Exception:
            pass

        max_attempts = 2 if pool else 1
        for attempt in range(max_attempts):
            proxy_url = pool.get() if pool else None
            try:
                if proxy_url:
                    kwargs.setdefault("proxy", proxy_url)
                resp = self.http.get(url, **kwargs)
                if resp.status_code < 400:
                    self._consecutive_errors = 0
                    if proxy_url and pool:
                        pool.mark_success(proxy_url)
                    # 成功一次就重置该域名的错误计数
                    if domain:
                        self._domain_errors[domain] = 0
                    return resp
                elif resp.status_code in (429, 503):
                    self._consecutive_errors += 1
                    if domain:
                        self._mark_domain_error(domain)
                    if proxy_url and pool:
                        pool.mark_failure(proxy_url)
                    continue
                # 405/502 也算域名不可达
                if resp.status_code in (405, 502):
                    if domain:
                        self._mark_domain_error(domain)
                return resp
            except Exception as e:
                self._consecutive_errors += 1
                if domain:
                    self._mark_domain_error(domain)
                if proxy_url and pool:
                    pool.mark_failure(proxy_url)
                if attempt < max_attempts - 1:
                    continue
                return None
        return None

    def log(self, msg: str):
        """收集器日志 — 有 console 时走 TUI，否则走 stderr"""
        if self._console:
            self._console.collector_log(self.agent_name, msg)
        else:
            log(f"[{self.agent_name}] {msg}")

    @staticmethod
    def add_args(parser: argparse.ArgumentParser):
        pass

    @classmethod
    def main(cls):
        parser = argparse.ArgumentParser(description=cls.__doc__ or cls.__name__)
        parser.add_argument("--target", required=True, help="目标主域名")
        parser.add_argument("--db", required=True, help="SQLite 数据库路径")
        cls.add_args(parser)
        args = parser.parse_args()
        instance = cls(target=args.target, db_path=args.db)
        instance.run()
