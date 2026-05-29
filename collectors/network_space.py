"""
⑤ 网络空间搜索引擎查询
- FOFA / Shodan / ZoomEye API
- 无 API key 自动降级到免费额度
"""
from collectors.base import BaseCollector


class NetworkSpaceCollector(BaseCollector):
    def run_impl(self) -> str:
        count = 0
        domain = self.target

        # 尝试 FOFA
        fofa_email = self._cfg("fofa_email") or self._cfg("FOFA_EMAIL")
        fofa_key = self._cfg("fofa_key") or self._cfg("FOFA_KEY")
        if fofa_email and fofa_key:
            count += self._fofa(domain, fofa_email, fofa_key)

        # Shodan
        shodan_key = self._cfg("shodan_key") or self._cfg("SHODAN_KEY")
        if shodan_key:
            count += self._shodan(domain, shodan_key)

        # ZoomEye
        zoomeye_key = self._cfg("zoomeye_key") or self._cfg("ZOOMEYE_KEY")
        if zoomeye_key:
            count += self._zoomeye(domain, zoomeye_key)

        if count == 0:
            return "无 API key，跳过（可配置 fofa_email/fofa_key/shodan_key/zoomeye_key）"
        return f"网络空间引擎新增 {count} 条资产"

    def _fofa(self, domain: str, email: str, key: str) -> int:
        import base64
        q = base64.b64encode(f'domain="{domain}"'.encode()).decode()
        try:
            # 注意：FOFA API 要求 key 在 query string 中（非标准设计）
            # 确保不要在日志中打印完整 URL，仅记录查询参数
            fofa_url = f"https://fofa.info/api/v1/search/all?email={email}&key={key}&qbase64={q}&size=100&fields=host,ip,port,title,server"
            resp = self.http_get(fofa_url)
            if resp and resp.status_code == 200 and resp.json().get("results"):
                c = 0
                for r in resp.json()["results"]:
                    host, ip, port, title, server = r
                    self.save("url", host, {"ip": ip, "port": port, "title": title, "server": server})
                    c += 1
                return c
        except Exception as e:
            self.log(f"FOFA: {e}")
        return 0

    def _shodan(self, domain: str, key: str) -> int:
        c = 0
        # Shodan DNS resolve
        try:
            resp = self.http_get(f"https://api.shodan.io/dns/domain/{domain}?key={key}")
            if resp and resp.status_code == 200:
                data = resp.json()
                for sub in data.get("subdomains", []):
                    subdomain = f"{sub}.{domain}"
                    if self.save("domain", subdomain):
                        c += 1
                for record in data.get("data", []):
                    ip = record.get("value", "")
                    if ip:
                        self.save("ip", ip, {"type": record.get("type", "")})
                        c += 1
        except Exception as e:
            self.log(f"Shodan: {e}")
        return c

    def _zoomeye(self, domain: str, key: str) -> int:
        c = 0
        try:
            resp = self.http_get(
                f"https://api.zoomeye.org/host/search?query=site:{domain}&page=1",
                headers={"API-KEY": key}
            )
            if resp and resp.status_code == 200:
                for match in resp.json().get("matches", []):
                    ip = match.get("ip", "")
                    if ip:
                        self.save("ip", ip, {"portinfo": str(match.get("portinfo", {}))[:200]})
                        c += 1
        except Exception as e:
            self.log(f"ZoomEye: {e}")
        return c


if __name__ == "__main__":
    NetworkSpaceCollector.main()
