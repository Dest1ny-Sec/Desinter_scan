"""
⑫ 移动资产 + 客户端漏洞挖掘 v2
- APK 下载 → 解包 → strings 提取硬编码密钥/端点
- iOS App 探测 (iTunes Search API)
- 小程序/微信 SDK 检测
- Firebase/云函数端点提取
"""
import re
import os
import tempfile
from urllib.parse import urljoin, urlparse
from collectors.base import BaseCollector
from core.utils import build_http_url, run_cmd, tool_available


# APK strings 中值得提取的敏感模式
SECRET_PATTERNS = [
    # API Keys & Tokens
    (r'(AIza[0-9A-Za-z\-_]{35})', "google_api_key"),
    (r'(AKIA[0-9A-Z]{16})', "aws_access_key"),
    (r'(amzn\.mws\.[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})', "aws_mws_key"),
    (r'(sk_live_[0-9a-zA-Z]{24})', "stripe_live_key"),
    (r'(rk_live_[0-9a-zA-Z]{24})', "stripe_live_key_rk"),
    (r'(pk_live_[0-9a-zA-Z]{24})', "stripe_pub_key"),
    (r'(SG\.[0-9A-Za-z\-_]{22}\.[0-9A-Za-z\-_]{43})', "sendgrid_key"),
    (r'(key-[0-9a-zA-Z]{32})', "sendgrid_key2"),
    (r'(xox[baprs]-[0-9a-zA-Z-]+)', "slack_token"),
    (r'(ghp_[0-9a-zA-Z]{36})', "github_pat"),
    (r'(github_pat_[0-9a-zA-Z_]{36,})', "github_pat_v2"),
    # URLs with credentials
    (r'(https?://[^:]+:[^@]+@[^\s"\'<>]+)', "url_with_creds"),
    # Firebase
    (r'(https?://[a-z0-9-]+\.firebaseio\.com)', "firebase_realtime"),
    (r'(https?://[a-z0-9-]+\.firebaseapp\.com)', "firebase_hosting"),
    (r'(https?://[a-z0-9-]+\.cloudfunctions\.net)', "firebase_functions"),
    # Internal endpoints
    (r'(https?://(?:api|app|admin|internal|private|dev|test|stage)\.[a-z0-9.-]+)', "internal_endpoint"),
    (r'(https?://[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}:[0-9]+)', "ip_endpoint"),
    # Common secret patterns
    (r'(["\'](?:secret|secret_key|app_secret|api_secret|private_key|password|token)["\']\s*[:=]\s*["\'][^"\']{6,}["\'])', "hardcoded_secret"),
    # Chinese cloud services
    (r'(https?://[a-z0-9-]+\.(?:myqcloud|tencentcos|aliyuncs|qiniucdn|upyun)\.com)', "cn_cloud_storage"),
    (r'(oss-[a-z0-9-]+\.aliyuncs\.com)', "aliyun_oss"),
    # OAuth
    (r'(ya29\.[0-9A-Za-z\-_]+)', "google_oauth"),
    (r'([0-9]+-[0-9A-Za-z_]{32}\.apps\.googleusercontent\.com)', "google_client_id"),
]


class MobileCollector(BaseCollector):
    def run_impl(self) -> str:
        count = 0

        # 1. iTunes API 查 iOS App
        self.log("搜索 iOS App...")
        count += self._search_ios_app()

        # 2. 搜索 APK 下载链接
        self.log("搜索 APK 下载链接...")
        count += self._search_apk()

        # 3. 从页面提取 APK + 下载分析
        self.log("提取页面 APK 链接并分析...")
        count += self._extract_and_analyze_apk()

        # 4. 移动端 API + 小程序检测
        self.log("检测移动端 API + 小程序...")
        count += self._detect_mobile_api()

        return f"发现 {count} 条移动资产"

    # ======================== iOS App ========================

    def _search_ios_app(self) -> int:
        """iTunes Search API 查找 iOS App"""
        c = 0
        company = self.target.split(".")[0]
        # 用公司名搜索
        try:
            resp = self.http_get(
                f"https://itunes.apple.com/search?term={company}&entity=software&limit=10",
                timeout=10
            )
            if resp and resp.status_code == 200:
                data = resp.json()
                for item in data.get("results", []):
                    bundle_id = item.get("bundleId", "")
                    app_name = item.get("trackName", "")
                    seller = item.get("sellerName", "")
                    # 检查是否和目标相关
                    seller_domain = seller.lower().replace(" ", "")
                    target_parts = self.target.replace("www.", "").split(".")
                    target_keyword = target_parts[0]
                    if target_keyword.lower() in bundle_id.lower() or \
                       target_keyword.lower() in app_name.lower() or \
                       target_keyword.lower() in seller_domain:
                        self.save("mobile", bundle_id, {
                            "type": "ios_app",
                            "app_name": app_name,
                            "seller": seller,
                            "bundle_id": bundle_id
                        })
                        c += 1
        except Exception as e:
            self.log(f"iOS search: {e}")
        return c

    # ======================== APK 搜索 ========================

    def _search_apk(self) -> int:
        c = 0
        company = self.target.split(".")[0]

        queries = [
            f"{company} apk 下载",
            f"{self.target} android app",
            f"{company} 安卓 下载",
        ]
        for q in queries[:1]:
            try:
                resp = self.http_get(
                    f"https://www.baidu.com/s?wd={q}",
                    headers={"User-Agent": "Mozilla/5.0 (compatible; InfoCollector/1.0)"}
                )
                if resp and resp.status_code == 200:
                    apk_urls = re.findall(r'(https?://[^\s"\'<>]+\.apk)', resp.text)
                    for url in set(apk_urls)[:10]:
                        self.save("mobile", url, {"type": "apk_search", "source": "baidu"})
                        c += 1
            except Exception:
                pass

        # 常见应用商店猜测
        pkg = f"com.{company}.*"
        self.save("mobile", pkg, {"type": "package_guess", "source": "heuristic"})
        c += 1
        return c

    # ======================== APK 提取 + 分析 ========================

    def _extract_and_analyze_apk(self) -> int:
        """从页面找 APK 链接 → 下载 → unzip → strings 提取秘密"""
        c = 0
        urls = self.db.get_asset_values("url")
        if not urls:
            urls = [build_http_url(self.target, "https")]

        apk_urls = set()

        # 从页面提取 APK 链接
        for url in (urls or [])[:30]:
            resp = self.http_get(url)
            if not resp or not resp.text:
                continue
            found = re.findall(r'(https?://[^\s"\'<>]+\.apk)', resp.text)
            for apk_url in found[:10]:
                apk_urls.add(apk_url)

        # 从 mobile 资产中拿之前搜到的 APK 链接
        saved_mobile = self.db.get_asset_values("mobile")
        for m in (saved_mobile or []):
            if m.endswith(".apk"):
                apk_urls.add(m)

        # 下载 + 分析
        has_strings = tool_available("strings")
        has_unzip = tool_available("unzip")

        for apk_url in list(apk_urls)[:5]:
            self.save("mobile", apk_url, {"type": "apk_found", "analyzed": False})
            c += 1

            if not (has_strings or has_unzip):
                continue

            # 下载 APK
            try:
                resp = self.http_get(apk_url, timeout=60)
                if not resp or not resp.content or len(resp.content) < 1000:
                    continue
            except Exception:
                continue

            with tempfile.TemporaryDirectory() as tmpdir:
                apk_path = os.path.join(tmpdir, "app.apk")
                with open(apk_path, "wb") as f:
                    f.write(resp.content)

                # 用 unzip 提取 AndroidManifest.xml（二进制→需要 aapt, 但我们用 strings）
                if has_unzip:
                    try:
                        run_cmd(["unzip", "-o", apk_path, "AndroidManifest.xml", "-d", tmpdir], timeout=15)
                        manifest_path = os.path.join(tmpdir, "AndroidManifest.xml")
                        if os.path.exists(manifest_path):
                            manifest_str = run_cmd(["strings", manifest_path], timeout=5)[0]
                            manifest_str = manifest_str or ""
                            # 提取 deep link schemes
                            schemes = re.findall(r'(?:scheme|host|pathPrefix|pathPattern)[^"]*"([^"]+)"', manifest_str)
                            for s in schemes[:5]:
                                self.save("mobile", s, {"type": "deep_link", "apk": apk_url})
                                c += 1
                            # 提取 exported activity
                            if "android:exported" in manifest_str:
                                acts = re.findall(r'([a-zA-Z][a-zA-Z0-9.]*Activity)', manifest_str)
                                for act in set(acts)[:5]:
                                    self.save("mobile", act, {
                                        "type": "exported_activity", "apk": apk_url
                                    })
                                    c += 1
                    except Exception:
                        pass

                # 用 strings 提取敏感信息
                if has_strings:
                    try:
                        all_strings = run_cmd(["strings", apk_path], timeout=30)[0]
                        all_strings = all_strings or ""
                        for pattern, ptype in SECRET_PATTERNS:
                            matches = re.findall(pattern, all_strings, re.IGNORECASE)
                            for m in matches[:3]:
                                val = m if isinstance(m, str) else m[0]
                                # 过滤明显的误报
                                if len(val) < 6:
                                    continue
                                # 脱敏存储
                                masked = val[:8] + "***" + val[-4:] if len(val) > 16 else val[:4] + "***"
                                self.save("sensitive", masked, {
                                    "type": ptype,
                                    "source": "apk_strings",
                                    "apk_url": apk_url
                                })
                                c += 1
                    except Exception:
                        pass

        return c

    # ======================== 移动端 API + 小程序 ========================

    def _detect_mobile_api(self) -> int:
        """移动端 API + 小程序 + WebView 特征检测"""
        c = 0
        domains = self.db.get_asset_values("domain")
        if not domains:
            domains = self.db.get_asset_values("subdomain")

        mobile_patterns = [
            # API 端点
            (r'/api/v[12]/app/', "app_api_v2"),
            (r'/api/v[345]/', "api_v3plus"),
            (r'/mapi/', "mobile_api"),
            (r'/app_api/', "app_api"),
            (r'/gateway\.', "api_gateway"),
            (r'/rest/v[12]/', "rest_api"),
            # 微信相关
            (r'wx\.config\s*\(', "wechat_js_sdk"),
            (r'wx\.ready\s*\(', "wechat_js_sdk"),
            (r'open\.weixin\.qq\.com', "wechat_open"),
            (r'res\.wx\.qq\.com', "wechat_resource"),
            (r'weixin://', "wechat_deep_link"),
            # 小程序
            (r'miniprogram\s*:', "miniprogram_config"),
            (r'/miniprogram/', "miniprogram_path"),
            (r'wxapkg', "wechat_mini_package"),
            (r'__wxAppCode__', "miniprogram_code"),
            # 支付宝
            (r'alipay://', "alipay_scheme"),
            (r'alipays://', "alipay_scheme"),
            (r'支付宝小程序', "alipay_miniprogram"),
            # 钉钉
            (r'dingtalk://', "dingtalk_scheme"),
            # WebView
            (r'@JavascriptInterface', "android_jsbridge"),
            (r'webkit\.messageHandlers', "ios_jsbridge"),
            (r'window\.webkit\.messageHandlers', "ios_jsbridge2"),
            (r'ReactNative', "react_native"),
            (r'Flutter', "flutter_app"),
            (r'Cordova', "cordova_app"),
            # Firebase
            (r'firebase\.initializeApp', "firebase_init"),
            (r'firebase\.auth\(\)', "firebase_auth"),
            (r'firestore\(\)', "firestore"),
            # 推送
            (r'jpush\.cn', "jpush"),
            (r'getui\.com', "getui"),
            (r'umeng\.com', "umeng_sdk"),
            # OAuth/登录 SDK
            (r'QQSDK', "qq_sdk"),
            (r'WechatSDK', "wechat_sdk"),
            (r'WeiboSDK', "weibo_sdk"),
            # 地图 SDK
            (r'AMap\.', "amap_sdk"),
            (r'BMap\.', "baidu_map_sdk"),
            # 支付 SDK
            (r'AlipaySDK', "alipay_sdk"),
            (r'WXPay', "wechat_pay"),
            (r'UnionPay', "unionpay"),
        ]

        for domain in (domains or [self.target])[:50]:
            for scheme in ["https", "http"]:
                url = build_http_url(domain, scheme)
                resp = self.http_get(url)
                if not resp:
                    continue
                body = resp.text or ""
                for pattern, ptype in mobile_patterns:
                    matches = re.findall(pattern, body, re.IGNORECASE)
                    for m in matches[:2]:
                        ctx = str(m)[:120] if isinstance(m, str) else str(m)[:120]
                        self.save("api", url, {"type": ptype, "match": ctx, "domain": domain})
                        c += 1
                # 每个域名只扫 HTTPS
                break
        return c


if __name__ == "__main__":
    MobileCollector.main()
