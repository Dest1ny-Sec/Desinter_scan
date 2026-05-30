"""
⑰ 批量截图 — gowitness 封装
对存活 URL 进行批量截图，生成可视化资产报告
"""
import os
from collectors.base import BaseCollector
from core.utils import log, run_cmd_streaming, tool_available


class ScreenshotCollector(BaseCollector):
    def run_impl(self) -> str:

        # 获取存活 URL
        urls = self.db.get_asset_values("url")
        if not urls:
            # 从 domain 构建
            domains = self.db.get_asset_values("domain")
            if not domains:
                domains = self.db.get_asset_values("subdomain")
            urls = [f"https://{d}" for d in (domains or [self.target])[:50]]

        urls = list(set(urls))[:100]  # 最多截图 100 个

        if not tool_available("gowitness"):
            return "gowitness 未安装，跳过截图。安装：go install github.com/sensepost/gowitness@latest"

        # gowitness 截图
        out_dir = f"output/{self.target}_screenshots"
        os.makedirs(out_dir, exist_ok=True)

        # 写入 URL 列表（用索引映射记录原始 URL）
        url_file = f"/tmp/{self.target}_urls.txt"
        url_index: dict[int, str] = {}
        with open(url_file, "w") as f:
            for i, u in enumerate(urls):
                f.write(u + "\n")
                url_index[i] = u

        self.log(f"gowitness 截图 {len(urls)} 个 URL...")
        out, err, rc = run_cmd_streaming([
            "gowitness", "scan", "file", "-f", url_file,
            "--screenshot-path", out_dir,
            "--timeout", "15",
            "--threads", "10",
            "--no-http",
        ], timeout=300)

        # 统计（用索引映射匹配原始 URL）
        screenshots = []
        for i, u in enumerate(urls):
            # gowitness 文件名格式有多种，尝试解析索引
            safe_prefix = u.replace("://", "_").replace(":", "_").replace("/", "_")[:80]
            for candidate in os.listdir(out_dir) if os.path.exists(out_dir) else []:
                if candidate.endswith(".png") and safe_prefix in candidate:
                    screenshots.append((candidate, u))
                    break

        for ss, orig_url in screenshots:
            self.save("screenshot", f"{out_dir}/{ss}", {
                "url": orig_url,
            })

        os.remove(url_file) if os.path.exists(url_file) else None
        return f"截图 {len(screenshots)} 个页面 → {out_dir}/"


if __name__ == "__main__":
    ScreenshotCollector.main()
