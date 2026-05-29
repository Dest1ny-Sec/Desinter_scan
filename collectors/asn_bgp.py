"""
⑮ ASN/BGP 枚举
- 通过 bgp.he.net / ipinfo.io 查询目标 ASN
- 展开该 ASN 下所有 IPv4 CIDR 段
- 用于发现 CDN 背后的真实 IP 段
"""
import re
import ipaddress
from collectors.base import BaseCollector
from core.utils import log, resolve_a


class AsnBgpCollector(BaseCollector):
    def run_impl(self) -> str:
        total = 0

        # 获取所有已知 IP
        ips = set(self.db.get_asset_values("ip"))
        ips.update(self.db.get_asset_values("ip_cdn"))

        # 如果没有已知 IP，解析主域
        if not ips:
            for ip in resolve_a(self.target):
                ips.add(ip)

        if not ips:
            return "无可用 IP 地址"

        seen_asns: set[str] = set()
        seen_cidrs: set[str] = set()

        for ip in list(ips)[:20]:
            asn_info = self._lookup_asn(ip)
            if not asn_info:
                continue

            asn = asn_info.get("asn", "")
            org = asn_info.get("org", "")
            if asn not in seen_asns:
                seen_asns.add(asn)
                self.save("asn", asn, {"org": org, "source_ip": ip})
                total += 1

            # 展开该 ASN 的 IP 段
            prefixes = self._get_prefixes(asn)
            for prefix in prefixes:
                if prefix not in seen_cidrs:
                    seen_cidrs.add(prefix)
                    self.save("cidr", prefix, {"asn": asn, "org": org})
                    total += 1

                    # 只对 <= /20 的段展开 /24（避免对 /8 等大段炸库）
                    try:
                        net = ipaddress.IPv4Network(prefix, strict=False)
                        if net.prefixlen >= 20:
                            for subnet in net.subnets(new_prefix=24):
                                cidr_str = str(subnet.network_address) + "/24"
                                if cidr_str not in seen_cidrs:
                                    seen_cidrs.add(cidr_str)
                                    self.save("cidr", cidr_str, {"asn": asn, "org": org, "parent": prefix})
                                    total += 1
                    except Exception:
                        pass

            # 安全上限，防止无限膨胀
            if total > 50000:
                break

        # 尝试通过 ipinfo.io 按组织查询
        total += self._enrich_ipinfo(self.target)

        return f"发现 {len(seen_asns)} 个 ASN, {len(seen_cidrs)} 个 IP 段, 共 {total} 条"

    def _lookup_asn(self, ip: str) -> dict | None:
        """通过 ipinfo.io 查询 ASN（免费 50k/月）"""
        token = self._cfg("ipinfo_token") or self._cfg("IPINFO_TOKEN") or ""
        url = f"https://ipinfo.io/{ip}/json"
        if token:
            url += f"?token={token}"

        try:
            resp = self.http_get(url)
            if resp and resp.status_code == 200:
                data = resp.json()
                org = data.get("org", "")
                asn = ""
                if org and org.startswith("AS"):
                    parts = org.split(" ", 1)
                    asn = parts[0]
                    org_name = parts[1] if len(parts) > 1 else parts[0]
                    return {"asn": asn, "org": org_name}
                else:
                    return {"asn": "", "org": org}
        except Exception as e:
            log(f"  ipinfo.io: {e}")
        return None

    def _get_prefixes(self, asn: str) -> list[str]:
        """通过 bgp.he.net 获取 ASN 的 IPv4 前缀"""
        prefixes = []
        asn_num = asn.replace("AS", "").strip()
        try:
            resp = self.http_get(
                f"https://bgp.he.net/{asn}",
                headers={"User-Agent": "Mozilla/5.0 (compatible; BGP/1.0)"}
            )
            if resp and resp.status_code == 200:
                # 提取 IPv4 前缀
                prefixes = re.findall(r'(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/\d{1,2})', resp.text)
        except Exception as e:
            log(f"  bgp.he.net: {e}")

        # 通过 ipinfo.io 的 ASN API
        if not prefixes:
            token = self._cfg("ipinfo_token") or ""
            try:
                url = f"https://ipinfo.io/{asn}?token={token}" if token else f"https://ipinfo.io/{asn}"
                resp = self.http_get(url)
                if resp and resp.status_code == 200:
                    # ipinfo.io 不直接返回 prefix 列表，降级
                    pass
            except Exception:
                pass

        return prefixes

    def _enrich_ipinfo(self, domain: str) -> int:
        """按组织名查询 ipinfo.io"""
        c = 0
        company = domain.split(".")[0]
        infos = self.db.get_asset_values("info")
        for info in infos[:3]:
            if len(info) > 2 and not info.startswith("icp"):
                company = info.strip().lower()
                break

        # 搜索 ipinfo.io
        token = self._cfg("ipinfo_token") or ""
        if token:
            try:
                resp = self.http_get(
                    f"https://ipinfo.io/search?q={company}",
                    headers={"Authorization": f"Bearer {token}"}
                )
                if resp and resp.status_code == 200:
                    for item in resp.json().get("results", [])[:10]:
                        org = item.get("org", "")
                        if org:
                            self.save("asn", org, {"type": "ipinfo_search"})
                            c += 1
            except Exception:
                pass

        return c


if __name__ == "__main__":
    AsnBgpCollector.main()
