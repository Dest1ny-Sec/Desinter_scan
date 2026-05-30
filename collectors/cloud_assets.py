"""
⑬ 云资产发现 — 增强版
三层发现策略：
  1. crt.sh 证书搜索 *.s3.amazonaws.com / *.cloudfront.net / *.azurewebsites.net 等
  2. 从子域名 CNAME 中提取云服务指向
  3. 精选 bucket 名探测（基于已知企业名，大幅减少候选）
"""
import re
import asyncio
from collectors.base import BaseCollector
from core.async_http import AsyncHTTP
from core.utils import log, resolve_cname

# 云服务 CNAME 特征 → 提取 bucket/账号
CLOUD_CNAME_PATTERNS = {
    "AWS S3": [
        (r'([a-zA-Z0-9][a-zA-Z0-9.-]*)\.s3\.amazonaws\.com', "bucket"),
        (r'([a-zA-Z0-9][a-zA-Z0-9.-]*)\.s3-website[^.]*\.amazonaws\.com', "bucket"),
    ],
    "AWS CloudFront": [
        (r'([a-zA-Z0-9][a-zA-Z0-9.-]*)\.cloudfront\.net', "distribution"),
    ],
    "Azure Blob": [
        (r'([a-zA-Z0-9][a-zA-Z0-9.-]*)\.blob\.core\.windows\.net', "storage_account"),
    ],
    "Azure WebApp": [
        (r'([a-zA-Z0-9][a-zA-Z0-9.-]*)\.azurewebsites\.net', "webapp"),
    ],
    "GCP Storage": [
        (r'([a-zA-Z0-9][a-zA-Z0-9.-]*)\.storage\.googleapis\.com', "bucket"),
    ],
    "GCP AppEngine": [
        (r'([a-zA-Z0-9][a-zA-Z0-9.-]*)\.appspot\.com', "app"),
    ],
    "GCP Firebase": [
        (r'([a-zA-Z0-9][a-zA-Z0-9.-]*)\.firebaseio\.com', "project"),
        (r'([a-zA-Z0-9][a-zA-Z0-9.-]*)\.firebaseapp\.com', "project"),
    ],
    "Aliyun OSS": [
        (r'([a-zA-Z0-9][a-zA-Z0-9.-]*)\.oss[^.]*\.aliyuncs\.com', "bucket"),
    ],
    "Aliyun CDN": [
        (r'([a-zA-Z0-9][a-zA-Z0-9.-]*)\.kunlun[^.]*\.com', "cdn"),
        (r'([a-zA-Z0-9][a-zA-Z0-9.-]*)\.w\.cdn\.service\.com', "cdn"),
    ],
    "腾讯云 COS": [
        (r'([a-zA-Z0-9][a-zA-Z0-9.-]*)\.cos[^.]*\.myqcloud\.com', "bucket"),
    ],
    "Heroku": [
        (r'([a-zA-Z0-9][a-zA-Z0-9.-]*)\.herokuapp\.com', "app"),
    ],
    "Vercel": [
        (r'([a-zA-Z0-9][a-zA-Z0-9.-]*)\.vercel\.app', "project"),
    ],
    "Netlify": [
        (r'([a-zA-Z0-9][a-zA-Z0-9.-]*)\.netlify\.app', "site"),
    ],
    "GitHub Pages": [
        (r'([a-zA-Z0-9][a-zA-Z0-9.-]*)\.github\.io', "repo"),
    ],
    "Shopify": [
        (r'([a-zA-Z0-9][a-zA-Z0-9.-]*)\.myshopify\.com', "store"),
    ],
    "Kinsta": [
        (r'([a-zA-Z0-9][a-zA-Z0-9.-]*)\.kinstacdn\.com', "cdn"),
    ],
    "DigitalOcean": [
        (r'([a-zA-Z0-9][a-zA-Z0-9.-]*)\.ondigitalocean\.app', "app"),
    ],
}


class CloudAssetCollector(BaseCollector):
    def run_impl(self) -> str:
        target = self.target
        found = {"cert_search": 0, "cname_analysis": 0, "bucket_probe": 0}

        # 1. 从 crt.sh 证书搜云服务域名
        found["cert_search"] = self._cert_cloud_search(target)

        # 2. 从已知子域名的 CNAME 指向发现云服务
        found["cname_analysis"] = self._cname_analysis()

        # 3. 精选 bucket 探测（只用已知企业名）
        found["bucket_probe"] = asyncio.run(self._probe_smart_buckets(target))

        total = sum(found.values())
        return (f"发现 {total} 条云资产: "
                f"证书 {found['cert_search']}, "
                f"CNAME {found['cname_analysis']}, "
                f"Bucket探测 {found['bucket_probe']}")

    def _cert_cloud_search(self, target: str) -> int:
        """从 crt.sh 证书中搜索云服务相关域名"""
        c = 0
        cloud_suffixes = [
            "s3.amazonaws.com", "s3-website", "cloudfront.net",
            "blob.core.windows.net", "azurewebsites.net", "azureedge.net",
            "storage.googleapis.com", "appspot.com", "firebaseio.com", "firebaseapp.com",
            "oss.aliyuncs.com", "cos.myqcloud.com",
            "herokuapp.com", "vercel.app", "netlify.app", "github.io",
            "myshopify.com", "ondigitalocean.app",
        ]

        for suffix in cloud_suffixes:
            try:
                resp = self.http_get(
                    f"https://crt.sh/?q=%.{target}%20%.{suffix}&output=json",
                    timeout=45
                )
                if not resp or resp.status_code != 200:
                    continue

                for entry in resp.json():
                    name = entry.get("name_value", "").lower()
                    for n in name.split("\n"):
                        n = n.strip().lstrip("*.")
                        # 必须同时包含目标域名的关键词和云服务后缀
                        if n and "." in n and suffix in n:
                            # 提取 target 的关键前缀
                            target_prefix = target.split(".")[0]
                            if target_prefix in n or any(
                                seg in n for seg in target.replace(".com.cn", "").replace(".com", "").split(".")
                            ):
                                self.save("cloud", n, {
                                    "type": "cert_cloud_match",
                                    "provider": suffix,
                                    "source": "certificate_transparency",
                                })
                                c += 1
            except Exception:
                pass

        log(f"  [crt.sh云搜索] → {c}")
        return c

    def _cname_analysis(self) -> int:
        """从已知子域名的 CNAME 记录中发现云服务"""
        c = 0
        domains = self.db.get_asset_values("domain")
        if not domains:
            domains = self.db.get_asset_values("subdomain")
        for domain in (domains or [])[:200]:
            cname = resolve_cname(domain)
            if not cname:
                continue

            cname_lower = cname.lower().rstrip(".")
            for provider, patterns in CLOUD_CNAME_PATTERNS.items():
                for pattern, asset_type in patterns:
                    m = re.search(pattern, cname_lower)
                    if m:
                        asset_id = m.group(1)
                        self.save("cloud", cname, {
                            "type": f"cname_{asset_type}",
                            "provider": provider,
                            "asset_id": asset_id,
                            "source_domain": domain,
                        })
                        c += 1
                        break
        log(f"  [CNAME分析] → {c}")
        return c

    async def _probe_smart_buckets(self, target: str) -> int:
        """精选探测 S3 bucket（只用已知企业名，不用模式拼凑）"""
        # 收集企业名候选
        companies = set()
        companies.add(target.split(".")[0])
        infos = self.db.get_asset_values("info")
        for info in infos[:5]:
            info = info.strip().lower()
            if len(info) > 2 and len(info) < 30:
                companies.add(info.replace(" ", "").replace("（", "").replace("）", ""))

        # 生成有限的候选（每个企业名 20 个组合，而非 500）
        candidates = []
        seen = set()
        for comp in companies:
            comp = comp.lower().replace("_", "-").strip("-")[:40]
            if comp in seen or len(comp) < 3:
                continue
            seen.add(comp)

            patterns = [
                comp, f"{comp}-prod", f"{comp}-dev", f"{comp}-test",
                f"{comp}-staging", f"{comp}-backup", f"{comp}-data",
                f"{comp}-assets", f"{comp}-static", f"{comp}-media",
                f"prod-{comp}", f"dev-{comp}", f"test-{comp}",
                f"{comp}-logs", f"{comp}-config", f"{comp}-terraform",
                f"{comp}-cloudformation",
            ]
            for bucket in patterns:
                if len(bucket) < 3 or len(bucket) > 63:
                    continue
                candidates.append({
                    "bucket": bucket,
                    "url": f"https://{bucket}.s3.amazonaws.com",
                })

        # 异步探测
        http = AsyncHTTP(concurrency=30, timeout=6, retry=1)
        open_count = 0
        restricted_count = 0

        async def probe(c):
            nonlocal open_count, restricted_count
            resp = await http.get(c["url"])
            if resp is None:
                return
            if resp.status_code == 200:
                self.save("cloud", c["url"], {
                    "type": "public_bucket",
                    "provider": "AWS S3",
                    "bucket": c["bucket"],
                    "status": 200,
                })
                open_count += 1
                log(f"  ★ [OPEN S3] {c['url']}")
            elif resp.status_code == 403:
                self.save("cloud", c["url"], {
                    "type": "restricted_bucket",
                    "provider": "AWS S3",
                    "bucket": c["bucket"],
                    "status": 403,
                })
                restricted_count += 1

        tasks = [probe(c) for c in candidates]
        await asyncio.gather(*tasks, return_exceptions=True)
        await http.close()

        log(f"  [Bucket探测] {len(candidates)} 候选 → {open_count} 公开, {restricted_count} 受限")
        return open_count + restricted_count


if __name__ == "__main__":
    CloudAssetCollector.main()
