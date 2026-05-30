"""
⑥ WAF / CDN 识别
通过响应头 + 敏感路径探测 + 页面内容识别 WAF
"""
import re
from collectors.base import BaseCollector
from core.utils import build_http_url

WAF_SIGNATURES = {
    "Cloudflare": [
        ("headers", "cf-ray"),
        ("headers", "__cfduid"),
        ("headers", "cf-cache-status"),
        ("server", "cloudflare"),
    ],
    "阿里云 WAF": [
        ("headers", "x-scdn-job"),
        ("headers", "ali-cdn-actual-ip"),
        ("cookies", "aliyungf"),
    ],
    "腾讯云 WAF": [
        ("headers", "x-cos-request-id"),
        ("cookies", "qc_waf"),
    ],
    "安全宝": [
        ("headers", "x-powered-by-anquanbao"),
    ],
    "百度云加速": [
        ("headers", "yunjiasu-nginx"),
        ("cookies", "__bsi"),
    ],
    "华为云 WAF": [
        ("headers", "x-huawei-waf"),
    ],
    "Akamai": [
        ("headers", "x-akamai-transformed"),
        ("server", "akamai"),
    ],
    "Fastly": [
        ("headers", "x-served-by"),
        ("headers", "x-cache"),
        ("server", "fastly"),
    ],
    "AWS CloudFront": [
        ("headers", "x-amz-cf-id"),
        ("headers", "x-amz-cf-pop"),
    ],
    "Barracuda": [
        ("headers", "barracuda"),
    ],
    "F5 BIG-IP": [
        ("headers", "bigipserver"),
        ("cookies", "bigipserver"),
    ],
    "Incapsula": [
        ("headers", "x-cdn"),
        ("cookies", "incap_ses"),
    ],
    "Sucuri": [
        ("headers", "x-sucuri-id"),
    ],
}

# WAF 页面内容特征 — 在页面 body 中检测
WAF_CONTENT_PATTERNS = [
    (r'<meta\s+name="aliyun_waf"', "阿里云 WAF"),
    (r'alibaba\s+cloud\s+waf', "阿里云 WAF"),
    (r'<title>\s*405\s*</title>', "WAF/ Gateway"),
    (r'"error_msg"\s*:\s*"not allowed"', "WAF/ Gateway"),
    (r'cloudflare-error', "Cloudflare"),
    (r'captcha-delay', "Cloudflare"),
    (r'challenge-platform', "Cloudflare"),
    (r'_cf_chl_opt', "Cloudflare"),
    (r'<title>\s*Access\s+Denied\s*</title>', "WAF/ Gateway"),
    (r'request blocked', "WAF/ Gateway"),
    (r'var arg1=.*athode', "阿里云 WAF"),  # Aliyun JS challenge fingerprint
]

# 用于触发 WAF 的敏感路径
WAF_TRIGGER_PATHS = [
    "/.git/HEAD",
    "/../../etc/passwd",
    "/wp-admin",
    "/admin/login",
]


class WafDetectCollector(BaseCollector):
    def run_impl(self) -> str:
        domains = self.db.get_asset_values("domain")
        if not domains:
            domains = self.db.get_asset_values("subdomain")
        if not domains:
            domains = [self.target]

        found = 0
        for domain in domains[:100]:
            self.log(f"检测 {domain}")
            waf_result = None

            for scheme in ["https", "http"]:
                url = build_http_url(domain, scheme)
                base_resp = self.http_get(url)
                if not base_resp:
                    continue

                # 1. 检查响应头 WAF 特征
                for waf_name, sigs in WAF_SIGNATURES.items():
                    for sig_type, sig_val in sigs:
                        matched = False
                        if sig_type == "headers":
                            if sig_val.lower() in (k.lower() for k in base_resp.headers.keys()):
                                matched = True
                            for v in base_resp.headers.values():
                                if isinstance(v, str) and sig_val.lower() in v.lower():
                                    matched = True
                        elif sig_type == "server":
                            server = base_resp.headers.get("Server", "")
                            if sig_val.lower() in server.lower():
                                matched = True
                        elif sig_type == "cookies":
                            if sig_val.lower() in (k.lower() for k in base_resp.cookies.keys()):
                                matched = True
                        if matched:
                            waf_result = waf_name
                            break
                    if waf_result:
                        break

                # 2. 检查页面内容 WAF 特征（全局）
                if not waf_result:
                    for pat, waf_name in WAF_CONTENT_PATTERNS:
                        if re.search(pat, base_resp.text[:3000], re.IGNORECASE):
                            waf_result = waf_name
                            break

                # 3. 发一个敏感路径请求触发 WAF
                if not waf_result:
                    for trigger_path in WAF_TRIGGER_PATHS:
                        trigger_url = url.rstrip("/") + trigger_path
                        trig_resp = self.http_get(trigger_url)
                        if not trig_resp:
                            continue

                        # 检查触发请求的响应头
                        for waf_name, sigs in WAF_SIGNATURES.items():
                            for sig_type, sig_val in sigs:
                                if sig_type == "headers":
                                    if sig_val.lower() in (k.lower() for k in trig_resp.headers.keys()):
                                        waf_result = waf_name
                                        break
                                    for v in trig_resp.headers.values():
                                        if isinstance(v, str) and sig_val.lower() in v.lower():
                                            waf_result = waf_name
                                            break
                                if waf_result:
                                    break
                            if waf_result:
                                break

                        # 检查触发请求的页面内容
                        if not waf_result:
                            for pat, waf_name in WAF_CONTENT_PATTERNS:
                                if re.search(pat, trig_resp.text[:3000], re.IGNORECASE):
                                    waf_result = waf_name
                                    break

                        if waf_result:
                            break

                # 4. 如果敏感路径返回 405/403 而正常路径返回 200，说明有 WAF
                if not waf_result:
                    trigger_url = url.rstrip("/") + "/.git/HEAD"
                    trig_resp = self.http_get(trigger_url)
                    if trig_resp and base_resp.status_code == 200 and trig_resp.status_code in (403, 405, 406):
                        waf_result = "WAF/ Gateway"

                break  # 只试一个 scheme

            if waf_result:
                self.save("waf", domain, {
                    "waf": waf_result,
                    "url": url,
                    "server": base_resp.headers.get("Server", ""),
                    "detection": "confirmed",
                })
            else:
                self.save("waf", domain, {
                    "waf": "none",
                    "url": url,
                    "server": base_resp.headers.get("Server", ""),
                })
            found += 1

        return f"检测 {len(domains[:100])} 个域名, 识别到 {found} 条 WAF 信息"


if __name__ == "__main__":
    WafDetectCollector.main()
