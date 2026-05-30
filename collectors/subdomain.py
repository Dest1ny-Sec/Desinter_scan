"""
② 子域名收集 — 增强版（10+ 免费数据源 + 置换引擎）
数据源：
  ✓ crt.sh, CertSpotter (证书透明度)
  ✓ AlienVault OTX, URLScan, CommonCrawl (被动DNS/爬虫)
  ✓ Riddler, Anubis, ThreatCrowd, HackerTarget (威胁情报)
  ✓ SecurityTrails, VirusTotal (可选API)
  ✓ DNS 字典爆破 (内置 300+ 常用前缀)
  ✓ 置换/变异引擎 (altdns 风格)
"""
import re
import os
import asyncio
import json
from collectors.base import BaseCollector
from core.utils import log, normalize_domain, resolve_a, run_cmd, tool_available, extract_root_domain
from core.async_http import AsyncHTTP


SUB_NAME = "subdomain"

# 置换规则 — 根据已知子域名变异出更多
PERMUTATION_RULES = {
    "prefix": ["admin", "dev", "test", "api", "www", "mail", "remote", "web", "app", "portal", "vpn", "cdn", "static"],
    "suffix": ["-dev", "-test", "-staging", "-prod", "-old", "-new", "-backup", "-v1", "-v2", "-beta", "-alpha"],
    "prefix_num": ["01", "02", "1", "2", "3"],
    "suffix_num": ["01", "02", "1", "2", "3"],
    "region": ["-cn", "-us", "-eu", "-ap", "-hk", "-sg", "-bj", "-sh", "-gz"],
    "env": ["dev-", "test-", "staging-", "prod-", "uat-"],
}


class SubdomainCollector(BaseCollector):
    def run_impl(self) -> str:
        target = normalize_domain(self.target)
        root = extract_root_domain(target)  # e.g. hust.edu.cn from www.hust.edu.cn
        all_found: set[str] = set()

        # ==== 证书透明度 ====
        all_found |= self._crtsh(root)
        all_found |= self._certspotter(root)

        # ==== 被动 DNS / 爬虫 ====
        all_found |= self._alienvault(root)
        all_found |= self._urlscan(root)
        all_found |= self._commoncrawl(root)

        # ==== 威胁情报 ====
        all_found |= self._riddler(root)
        all_found |= self._anubis(root)
        all_found |= self._threatcrowd(root)
        all_found |= self._hackertarget(root)

        # ==== API 数据源 (可选) ====
        if self._cfg("vt_api_key"):
            all_found |= self._virustotal(root)
        if self._cfg("securitytrails_key"):
            all_found |= self._securitytrails(root)

        # ==== 外部工具 ====
        if tool_available("subfinder"):
            all_found |= self._subfinder(root)

        # ==== DNS 爆破 ====
        all_found |= self._dns_brute(root)

        # ==== 置换引擎 ====
        all_found |= self._permutation_engine(root, all_found)

        # ==== 搜索引擎 ====
        all_found |= self._bing_search(root)

        # 过滤与入库：匹配根域下的所有子域 + 原始目标
        valid = {d for d in all_found
                 if (d.endswith("." + root) or d == root or d == target)
                 and "*" not in d and len(d) < 255}
        new_count = 0
        for sub in sorted(valid):
            ips = resolve_a(sub)
            if self.save(SUB_NAME, sub, {"ips": ips[:5] if ips else []}):
                new_count += 1

        return f"发现 {len(valid)} 个子域名（新增 {new_count}），来自 {len(all_found)} 个原始结果"

    # ==================== 数据源实现 ====================

    def _crtsh(self, target: str) -> set[str]:
        results = set()
        try:
            resp = self.http_get(f"https://crt.sh/?q=%.{target}&output=json", timeout=45)
            if resp and resp.status_code == 200:
                for entry in resp.json():
                    name = entry.get("name_value", "").lower()
                    for n in name.split("\n"):
                        n = n.strip().lstrip("*.").lower()
                        if n and "." in n:
                            results.add(n)
        except Exception:
            pass
        log(f"  [crt.sh] → {len(results)}")
        return results

    def _certspotter(self, target: str) -> set[str]:
        results = set()
        try:
            resp = self.http_get(f"https://api.certspotter.com/v1/issuances?domain={target}&include_subdomains=true&expand=dns_names", timeout=30)
            if resp and resp.status_code == 200:
                for item in resp.json():
                    for name in item.get("dns_names", []):
                        results.add(name.lower())
        except Exception:
            pass
        log(f"  [CertSpotter] → {len(results)}")
        return results

    def _alienvault(self, target: str) -> set[str]:
        results = set()
        try:
            resp = self.http_get(f"https://otx.alienvault.com/api/v1/indicators/domain/{target}/passive_dns", timeout=30)
            if resp and resp.status_code == 200:
                for entry in resp.json().get("passive_dns", []):
                    hostname = entry.get("hostname", "").lower().rstrip(".")
                    if hostname and "." in hostname:
                        results.add(hostname)
        except Exception:
            pass
        log(f"  [AlienVault] → {len(results)}")
        return results

    def _urlscan(self, target: str) -> set[str]:
        results = set()
        try:
            resp = self.http_get(f"https://urlscan.io/api/v1/search/?q=domain:{target}&size=200", timeout=30)
            if resp and resp.status_code == 200:
                for item in resp.json().get("results", []):
                    page = item.get("page", {})
                    hostname = page.get("domain", "").lower()
                    if hostname and "." in hostname:
                        results.add(hostname)
        except Exception:
            pass
        log(f"  [URLScan] → {len(results)}")
        return results

    def _commoncrawl(self, target: str) -> set[str]:
        results = set()
        index_url = f"https://index.commoncrawl.org/collinfo.json"
        try:
            resp = self.http_get(index_url, timeout=20)
            if resp and resp.status_code == 200:
                # 使用最新的 index
                indexes = resp.json()
                latest = indexes[-1]["id"] if indexes else "CC-MAIN-2024-51"

                cdx_url = f"https://index.commoncrawl.org/{latest}-index?url=*.{target}/*&output=json&fl=url&limit=200"
                resp2 = self.http_get(cdx_url, timeout=45)
                if resp2 and resp2.status_code == 200:
                    from urllib.parse import urlparse
                    for line in resp2.text.strip().split("\n"):
                        try:
                            data = json.loads(line)
                            parsed = urlparse(data.get("url", ""))
                            if parsed.hostname:
                                results.add(parsed.hostname.lower())
                        except Exception:
                            pass
        except Exception:
            pass
        log(f"  [CommonCrawl] → {len(results)}")
        return results

    def _riddler(self, target: str) -> set[str]:
        results = set()
        try:
            resp = self.http_get(f"https://riddler.io/search/exportcsv?q=pld:{target}", timeout=30,
                                 headers={"User-Agent": "Mozilla/5.0"})
            if resp and resp.status_code == 200:
                for line in resp.text.strip().split("\n"):
                    parts = line.strip().split(",")
                    if parts:
                        host = parts[0].strip().lower().rstrip(".")
                        if host and "." in host:
                            results.add(host)
        except Exception:
            pass
        log(f"  [Riddler] → {len(results)}")
        return results

    def _anubis(self, target: str) -> set[str]:
        results = set()
        try:
            resp = self.http_get(f"https://jldc.me/anubis/subdomains/{target}", timeout=30)
            if resp and resp.status_code == 200:
                for sub in resp.json():
                    if isinstance(sub, str):
                        results.add(sub.lower().rstrip("."))
        except Exception:
            pass
        log(f"  [Anubis] → {len(results)}")
        return results

    def _threatcrowd(self, target: str) -> set[str]:
        results = set()
        try:
            resp = self.http_get(f"https://www.threatcrowd.org/searchApi/v2/domain/report/?domain={target}", timeout=30)
            if resp and resp.status_code == 200:
                for sub in resp.json().get("subdomains", []):
                    results.add(sub.lower().rstrip("."))
        except Exception:
            pass
        log(f"  [ThreatCrowd] → {len(results)}")
        return results

    def _hackertarget(self, target: str) -> set[str]:
        results = set()
        try:
            resp = self.http_get(f"https://api.hackertarget.com/hostsearch/?q={target}", timeout=30)
            if resp and resp.status_code == 200:
                for line in resp.text.strip().split("\n"):
                    parts = line.strip().split(",")
                    if parts:
                        results.add(parts[0].lower().rstrip("."))
        except Exception:
            pass
        log(f"  [HackerTarget] → {len(results)}")
        return results

    def _subfinder(self, target: str) -> set[str]:
        out, err, rc = run_cmd(["subfinder", "-d", target, "-silent", "-timeout", "60"], timeout=120)
        results = {l.strip().lower() for l in out.splitlines() if l.strip() and "." in l}
        log(f"  [subfinder] → {len(results)}")
        return results

    def _virustotal(self, target: str) -> set[str]:
        key = self._cfg("vt_api_key")
        results = set()
        try:
            resp = self.http_get(
                f"https://www.virustotal.com/api/v3/domains/{target}/subdomains?limit=100",
                headers={"x-apikey": key}, timeout=30
            )
            if resp and resp.status_code == 200:
                for item in resp.json().get("data", []):
                    sid = item.get("id", "").lower()
                    if sid:
                        results.add(sid)
        except Exception:
            pass
        log(f"  [VirusTotal] → {len(results)}")
        return results

    def _securitytrails(self, target: str) -> set[str]:
        key = self._cfg("securitytrails_key")
        results = set()
        try:
            resp = self.http_get(
                f"https://api.securitytrails.com/v1/domain/{target}/subdomains?children_only=true",
                headers={"apikey": key}, timeout=30
            )
            if resp and resp.status_code == 200:
                for sub in resp.json().get("subdomains", []):
                    results.add(f"{sub}.{target}".lower())
        except Exception:
            pass
        log(f"  [SecurityTrails] → {len(results)}")
        return results

    def _dns_brute(self, target: str) -> set[str]:
        """DNS 字典爆破 — 默认扫 2000 词（快速），--deep 模式扫 8000，full_brute 用 175 万字典扫 50000"""
        wordlist_path = self._cfg("subdomain_wordlist", "./data/subdomains.txt")
        full_path = self._cfg("subdomain_wordlist_full", "./data/subdomains_full.txt")
        results = set()
        deep = self._cfg("deep", False)

        # 快速爆破：默认 2000，deep 模式 8000
        path = wordlist_path
        limit = 8000 if deep else 2000
        if os.path.exists(path):
            with open(path) as f:
                for i, line in enumerate(f):
                    if i >= limit:
                        break
                    w = line.strip().lower()
                    if not w or w.startswith("#"):
                        continue
                    sub = f"{w}.{target}"
                    if sub not in results and resolve_a(sub):
                        results.add(sub)
                    if i > 0 and i % 500 == 0:
                        self.log(f"DNS 爆破 {i}/{limit} ... 已命中 {len(results)}")
            log(f"  [DNS爆破-快速] {min(166302, limit)} 词 → {len(results)} 命中")

        # 全量爆破（如果开启）
        if self._cfg("full_brute", False) and os.path.exists(full_path):
            full_limit = 50000
            with open(full_path) as f:
                for i, line in enumerate(f):
                    if i >= full_limit:
                        break
                    w = line.strip().lower()
                    if not w or w.startswith("#"):
                        continue
                    sub = f"{w}.{target}"
                    if sub not in results and resolve_a(sub):
                        results.add(sub)
            log(f"  [DNS爆破-全量] {min(1751307, full_limit)} 词 → {len(results)} 命中")

        return results

    def _permutation_engine(self, target: str, existing: set[str]) -> set[str]:
        """置换引擎：根据已有子域名变异出新的候选名"""
        results = set()
        # 提取已有子域名的前缀部分
        prefixes: set[str] = set()
        for sub in existing:
            if sub.endswith("." + target):
                prefix = sub[:-len(target) - 1]
                if prefix and len(prefix) > 1:
                    prefixes.add(prefix)

        # 对每个已知前缀做置换
        for pfx in list(prefixes)[:30]:
            # 剥离已有的数字后缀
            base = re.sub(r'\d+$', '', pfx).strip("-").strip("_")
            # 剥离环境后缀
            for env in ["-dev", "-test", "-staging", "-prod", "-old", "-beta", "-alpha",
                         "-v1", "-v2", "-cn", "-us", "-eu"]:
                if base.endswith(env):
                    base = base[:-len(env)]
                    break
            # 剥离环境前缀
            for env in ["dev-", "test-", "staging-", "prod-", "uat-"]:
                if base.startswith(env):
                    base = base[len(env):]
                    break

            if len(base) < 2:
                continue

            # 生成变体
            variants = [
                base,
                f"{base}01", f"{base}02", f"{base}1",
                f"{base}-dev", f"{base}-test", f"{base}-staging",
                f"{base}-prod", f"{base}-old", f"{base}-new",
                f"{base}-v1", f"{base}-v2", f"{base}-cn",
                f"dev-{base}", f"test-{base}", f"prod-{base}",
                f"admin-{base}", f"api-{base}",
            ]
            for v in variants:
                sub = f"{v}.{target}".lower()
                if sub not in existing and resolve_a(sub):
                    results.add(sub)

        log(f"  [置换引擎] {len(prefixes)} 前缀 → {len(results)} 个新发现")
        return results

    def _bing_search(self, target: str) -> set[str]:
        results = set()
        try:
            resp = self.http_get(
                f"https://www.bing.com/search?q=site:{target}&count=50",
                headers={"User-Agent": "Mozilla/5.0 (compatible; SubCollector/1.0)"},
                timeout=20
            )
            if resp and resp.status_code == 200:
                urls = re.findall(rf'https?://([a-zA-Z0-9.-]*\.{re.escape(target)})', resp.text)
                results |= {u.lower() for u in urls}
        except Exception:
            pass
        log(f"  [Bing] → {len(results)}")
        return results


if __name__ == "__main__":
    SubdomainCollector.main()
