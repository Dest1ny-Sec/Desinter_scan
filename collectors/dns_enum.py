"""
⑭ DNS 记录全枚举
- A / AAAA / CNAME / MX / NS / TXT / SOA / SRV / CAA 全量查询
- SPF / DMARC / DKIM 检测（泄漏邮件网关IP和内网信息）
- AXFR 域传送尝试
- 泛解析检测
"""
import socket
from collectors.base import BaseCollector
from core.utils import log, resolve_a
import dns.resolver
import dns.zone
import dns.query


RECORD_TYPES = ["A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "CAA", "SRV"]


class DnsEnumCollector(BaseCollector):
    def run_impl(self) -> str:
        total = 0

        # 获取所有子域名
        domains = self.db.get_asset_values("domain")
        if not domains:
            domains = self.db.get_asset_values("subdomain")
        if not domains:
            domains = [self.target]

        # 只查主域 + 少量子域（太多了没意义）
        targets = [self.target]
        targets += [d for d in domains if d != self.target][:10]

        resolver = dns.resolver.Resolver()
        resolver.timeout = 5
        resolver.lifetime = 10

        for domain in targets:
            total += self._enum_records(domain, resolver)

        # 泛解析检测
        has_wildcard = self._detect_wildcard(self.target, resolver)
        if has_wildcard:
            self.save("info", self.target, {"type": "wildcard_dns", "detected": True})
            total += 1

        # 域传送尝试
        total += self._try_axfr(self.target)

        return f"枚举 {len(targets)} 个域名, 发现 {total} 条 DNS 记录"

    def _enum_records(self, domain: str, resolver: dns.resolver.Resolver) -> int:
        c = 0
        for rtype in RECORD_TYPES:
            try:
                answers = resolver.resolve(domain, rtype)
                for ans in answers:
                    val = str(ans).rstrip(".")
                    self.save("dns_record", f"{domain}:{rtype}", {
                        "domain": domain,
                        "type": rtype,
                        "value": val[:500],
                    })
                    c += 1

                    # SPF/DMARC 特殊处理 — 提取 IP 和域名
                    if rtype == "TXT" and ("v=spf1" in val or "v=DMARC1" in val):
                        for ip in self._extract_ips(val):
                            self.save("ip", ip, {"source": "spf_record", "domain": domain})
                        for d in self._extract_domains(val):
                            self.save("domain", d, {"source": "spf_record"})

                    # MX 记录提取 — 邮件服务器往往防护薄弱
                    if rtype == "MX":
                        # 解析 MX 主机名对应的 IP
                        mx_ips = resolve_a(val)
                        for ip in mx_ips:
                            self.save("ip", ip, {"type": "mx_server", "hostname": val})

            except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN,
                    dns.resolver.NoNameservers, dns.exception.Timeout):
                pass
        return c

    def _extract_ips(self, txt: str) -> list[str]:
        import re
        return re.findall(r'\bip4:([0-9./]+)\b', txt) + re.findall(r'\b([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})\b', txt)

    def _extract_domains(self, txt: str) -> list[str]:
        import re
        return re.findall(r'include:([a-zA-Z0-9.-]+)', txt)

    def _detect_wildcard(self, domain: str, resolver: dns.resolver.Resolver) -> bool:
        """泛解析检测"""
        import random
        import string
        rand_sub = ''.join(random.choices(string.ascii_lowercase + string.digits, k=12))
        try:
            answers = resolver.resolve(f"{rand_sub}.{domain}", "A")
            return len(answers) > 0
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            return False
        except Exception:
            return False

    def _try_axfr(self, domain: str) -> int:
        """尝试 DNS 域传送"""
        c = 0
        # 先获取 NS 服务器
        try:
            ns_answers = dns.resolver.resolve(domain, "NS")
            ns_servers = [str(ns).rstrip(".") for ns in ns_answers]
        except Exception:
            return 0

        for ns in ns_servers:
            # 解析 NS 的 IP
            ns_ips = resolve_a(ns)
            for ns_ip in ns_ips[:3]:
                try:
                    zone_data = dns.zone.from_xfr(dns.query.xfr(ns_ip, domain, timeout=10))
                    for name, node in zone_data.nodes.items():
                        for rdataset in node.rdatasets:
                            for rdata in rdataset:
                                val = f"{name}.{domain}:{rdataset.rdtype.name}"
                                self.save("dns_record", val, {
                                    "source": "axfr",
                                    "ns": ns,
                                    "type": rdataset.rdtype.name,
                                    "value": str(rdata),
                                })
                                c += 1
                    log(f"  [AXFR] {ns} ({ns_ip}) → {c} 条记录！")
                except Exception:
                    pass

        return c


if __name__ == "__main__":
    DnsEnumCollector.main()
