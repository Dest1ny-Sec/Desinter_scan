"""
① 企业产权信息收集
- WHOIS 查询（通过 python-whois）
- ICP 备案查询（通过在线接口）
- 提取企业名、注册邮箱、名称服务器等
"""
import re
from collectors.base import BaseCollector


class EnterpriseCollector(BaseCollector):
    """收集企业 WHOIS/ICP 信息，提取关联资产线索"""

    def run_impl(self) -> str:
        count = 0
        domain = self.target

        # 1. WHOIS 查询
        try:
            import whois
            w = whois.whois(domain)
            if w.domain_name:
                names = w.domain_name if isinstance(w.domain_name, list) else [w.domain_name]
                for n in names:
                    n = n.lower().strip()
                    self.save("domain", n)
                    count += 1

            if w.registrar:
                self.save("info", w.registrar, {"type": "registrar"})
                count += 1
            if w.registrant_organization:
                org = w.registrant_organization.strip()
                self.save("info", org, {"type": "registrant_org"})
                count += 1
            if w.creation_date:
                cd = w.creation_date
                if isinstance(cd, list):
                    cd = cd[0]
                self.save("info", str(cd), {"type": "creation_date"})
                count += 1

            emails = w.emails if isinstance(w.emails, list) else ([w.emails] if w.emails else [])
            for e in emails:
                e = e.strip().lower()
                if "@" in e:
                    self.save("email", e)
                    self.save("info", e.split("@")[1], {"type": "email_domain"})
                    count += 2

            name_servers = w.name_servers if isinstance(w.name_servers, list) else (
                [w.name_servers] if w.name_servers else [])
            for ns in name_servers:
                ns = ns.strip().lower().rstrip(".")
                self.save("nameserver", ns)
                count += 1

        except Exception as e:
            self.log(f"WHOIS failed: {e}")

        # 2. ICP 备案查询（beianx.cn 免费接口）
        try:
            resp = self.http_get(
                f"https://api.beianx.cn/icp/query?domain={domain}",
                headers={"Referer": "https://www.beianx.cn/"}
            )
            if resp and resp.status_code == 200:
                data = resp.json()
                if data.get("code") == 200 and data.get("data"):
                    icp = data["data"]
                    icp_no = icp.get("icp_no", "")
                    company = icp.get("company_name", "")
                    if icp_no:
                        self.save("info", icp_no, {"type": "icp_no"})
                        count += 1
                    if company:
                        self.save("info", company, {"type": "icp_company"})
                        count += 1
        except Exception as e:
            self.log(f"ICP query failed: {e}")

        return f"收集到 {count} 条企业/产权信息"


if __name__ == "__main__":
    EnterpriseCollector.main()
