"""
⑲ GitHub 源码/信息泄露搜索
通过 GitHub dork 搜索发现公开的仓库/文件。
注意：搜索命中 ≠ 已确认泄露，需要人工点开验证。
"""
import re
import asyncio
from urllib.parse import quote_plus
from collectors.base import BaseCollector
from core.async_http import AsyncHTTP
from core.utils import log

GITHUB_DORKS = {
    "配置文件泄露": [
        '"{target}" filename:.env',
        '"{target}" filename:application.properties',
        '"{target}" filename:config.yml',
        '"{target}" filename:settings.py',
        '"{target}" filename:web.config',
        '"{target}" filename:database.yml',
        '"{target}" filename:credentials',
        '"{target}" filename:.npmrc',
        '"{target}" filename:.dockercfg',
    ],
    "密钥泄露": [
        '"{target}" password',
        '"{target}" secret_key',
        '"{target}" api_key',
        '"{target}" access_key',
        '"{target}" token',
        '"{target}" jdbc:mysql',
        '"{target}" jdbc:postgresql',
        '"{target}" mongodb://',
        '"{target}" redis://',
        '"{target}" connectionString',
        '"{target}" AKIA',
        '"{target}" BEGIN RSA PRIVATE KEY',
    ],
    "内部资产泄露": [
        '"{target}" internal',
        '"{target}" intranet',
        '"{target}" dev',
        '"{target}" staging',
        '"{target}" preprod',
        '"{target}" db_host',
        '"{target}" db_password',
        '"{target}" smtp_password',
    ],
    "企业关联": [
        '"{company}" config',
        '"{company}" api',
        '"{company}" database',
        '"{company}" deploy',
        '"{domain}" dump',
    ],
}


class GithubLeakCollector(BaseCollector):
    """GitHub 代码搜索 — 检测可能泄露的仓库"""

    def run_impl(self) -> str:
        target = self.target
        company = target.split(".")[0]
        infos = self.db.get_asset_values("info")
        for info in infos:
            if len(info) > 2 and not info.startswith("icp") and len(info) < 50:
                company = info.strip().lower().replace(" ", "")
                break

        dorks_expanded = []
        for category, dorks in GITHUB_DORKS.items():
            for dork in dorks[:8]:
                expanded = dork.format(target=target, domain=target, company=company)
                dorks_expanded.append((category, expanded))

        found = asyncio.run(self._search_github(dorks_expanded))
        return f"执行 {len(dorks_expanded)} 次 GitHub dork 搜索, 发现 {found} 条待验证结果"

    async def _search_github(self, dorks: list[tuple[str, str]]) -> int:
        http = AsyncHTTP(concurrency=4, timeout=15, retry=1)
        found_count = 0

        async def search_one(category: str, dork: str) -> int:
            local_count = 0
            encoded = quote_plus(dork)
            url = f"https://github.com/search?q={encoded}&type=code"

            resp = await http.get(
                url,
                headers={
                    "User-Agent": "Mozilla/5.0 (compatible; InfoGather/1.0)",
                    "Accept": "text/html,application/xhtml+xml",
                }
            )
            if not resp or resp.status_code != 200:
                return 0

            html = resp.text
            # 提取搜索结果中的 repo 链接
            repo_matches = re.findall(
                r'href="/([^/]+)/([^/]+)/blob/[^"]+\.(?:py|js|ts|java|go|rb|php|yaml|yml|json|xml|conf|config|properties|env|txt|sh|sql)"',
                html
            )
            seen_repos = set()
            for org, repo in repo_matches[:5]:
                repo_full = f"github.com/{org}/{repo}"
                if repo_full not in seen_repos:
                    seen_repos.add(repo_full)
                    # 用 github_hit 类型而非 leak，避免触发 CRITICAL 告警
                    # 搜索命中有很多是误报，需要人工点开验证
                    self.save("github_hit", dork, {
                        "type": "github_search",
                        "category": category,
                        "repo": f"https://{repo_full}",
                        "dork": dork,
                        "verified": False,  # 未人工确认
                        "note": "需人工访问验证是否真实泄露",
                    })
                    local_count += 1

            if local_count > 0:
                log(f"  [GitHub] {category}: {local_count} 发现 → \"{dork[:60]}...\"")
            return local_count

        tasks = [search_one(cat, dork) for cat, dork in dorks]
        batch_size = 3
        for i in range(0, len(tasks), batch_size):
            batch = tasks[i:i + batch_size]
            results = await asyncio.gather(*batch, return_exceptions=True)
            for r in results:
                if isinstance(r, int):
                    found_count += r
            if i + batch_size < len(tasks):
                await asyncio.sleep(2)

        await http.close()
        return found_count


if __name__ == "__main__":
    GithubLeakCollector.main()
