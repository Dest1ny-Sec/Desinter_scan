"""
报告生成器 - 从 DB 导出统计、JSON、Markdown、HTML
用法: python -m core.reporter --target example.com --db output/example.db --mode [stats|json|markdown|html]
"""
import argparse
import json
import os
from datetime import datetime
from core.db import Database


def mode_stats(db: Database):
    """打印资产统计"""
    count = db.get_asset_count()
    total = sum(count.values())
    print(f"\n{'='*50}")
    print(f"  Target: {db.target_root}")
    print(f"  Total Assets: {total}")
    print(f"{'='*50}")
    for atype, cnt in sorted(count.items(), key=lambda x: -x[1]):
        print(f"  {atype:20s} → {cnt}")
    print(f"{'='*50}\n")


def mode_json(db: Database, out_path: str):
    """导出全部资产为 JSON"""
    assets = db.get_all_assets()
    # 解析 extra 字段
    for a in assets:
        if isinstance(a.get("extra"), str):
            try:
                a["extra"] = json.loads(a["extra"])
            except json.JSONDecodeError:
                pass

    output = {
        "target": db.target_root,
        "generated_at": datetime.now().isoformat(),
        "total": len(assets),
        "by_type": db.get_asset_count(),
        "scan_log": db.get_logs(),
        "assets": assets,
    }
    os.makedirs(os.path.dirname(out_path) or ".", exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(output, f, ensure_ascii=False, indent=2)
    print(f"JSON report saved to: {out_path}")


def mode_markdown(db: Database, out_path: str):
    """导出为 Markdown 报告"""
    assets = db.get_all_assets()
    count = db.get_asset_count()
    total = sum(count.values())

    lines = [
        f"# INTERSCAN 资产收集报告",
        f"",
        f"**Target:** `{db.target_root}`  ",
        f"**生成时间:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}  ",
        f"**总资产数:** {total}  ",
        f"",
        f"---",
        f"",
        f"## 资产类型统计",
        f"",
        f"| 类型 | 数量 |",
        f"|------|------|",
    ]
    for atype, cnt in sorted(count.items(), key=lambda x: -x[1]):
        lines.append(f"| {atype} | {cnt} |")

    lines += [
        f"",
        f"---",
        f"",
        f"## 资产详情",
        f"",
    ]

    current_type = None
    for a in assets:
        if a["asset_type"] != current_type:
            current_type = a["asset_type"]
            lines.append(f"### {current_type}")
            lines.append("")

        extra = a.get("extra", "{}")
        if isinstance(extra, str):
            try:
                extra = json.loads(extra)
            except json.JSONDecodeError:
                extra = {}

        lines.append(f"- **{a['asset_value']}**")
        if extra:
            for k, v in extra.items():
                v_str = str(v)[:200]
                lines.append(f"  - {k}: {v_str}")
        lines.append(f"  - source: `{a['source_agent']}`")
        lines.append("")

    md = "\n".join(lines)
    os.makedirs(os.path.dirname(out_path) or ".", exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as f:
        f.write(md)
    print(f"Markdown report saved to: {out_path}")


def mode_html(db: Database, out_path: str):
    """导出为自包含 HTML 报告 — 高价值资产表格 + 低价值折叠 + 导出按钮"""

    def _e(s):
        return str(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")

    # ---- 推理引擎 ----
    def _why(a):
        """根据资产类型和 extra 字段自动生成攻击理由"""
        at = a["asset_type"]
        ex = a.get("extra", {}) or {}
        typ = ex.get("type", "")
        sev = ex.get("severity", "")
        prov = ex.get("provider", "")

        # 精确匹配
        rules = [
            # 未授权服务
            (at == "vulnerable" and "redis_unauth" in str(ex), "Redis 未授权访问 — 可直接写入 SSH 公钥或 crontab 获取服务器权限", 10),
            (at == "vulnerable" and "docker_unauth" in str(ex), "Docker API 未授权 — 可创建特权容器逃逸至宿主机", 10),
            (at == "vulnerable" and "mongodb_unauth" in str(ex), "MongoDB 未授权 — 可读取/篡改数据库数据", 9),
            (at == "vulnerable" and "es_unauth" in str(ex), "Elasticsearch 未授权 — 可读取全部索引，可能含敏感业务数据", 8),
            (at == "vulnerable" and "cname_takeover" in str(ex), f"CNAME 接管风险 — 指向已释放的云服务，可被劫持", 9),
            # 源码泄露
            (at == "leak" and ".git" in str(ex), ".git 源码泄露 — 可完整恢复源代码，提取密钥、数据库密码、内部架构", 10),
            (at == "leak" and "js_secret" in str(ex), "JS 硬编码密钥 — 直接暴露 AK/SK/Token/数据库连接串", 8),
            (at == "leak" and "backup" in str(ex).lower(), "备份文件泄露 — 可能含数据库完整导出、源码压缩包", 8),
            (at == "leak" and "Swagger" in str(ex), "Swagger/API 文档暴露 — 列出全部 API 端点、参数、认证方式", 7),
            (at == "leak" and "Actuator" in str(ex), "Spring Actuator 暴露 — 可读取 env/mappings/heapdump 等敏感端点", 8),
            (at == "leak" and "Druid" in str(ex), "Druid 监控面板 — 可查看 Session、数据源、SQL 执行统计", 7),
            (at == "leak" and "phpinfo" in str(ex).lower(), "phpinfo() 暴露 — 泄露 PHP 配置、内网 IP、文件路径", 6),
            (at == "leak" and ".env" in str(ex), ".env 配置文件泄露 — 含数据库密码、API 密钥、APP_KEY", 9),
            (at == "leak" and "config" in str(ex).lower(), "配置文件泄露 — 可能含数据库密码、加密密钥", 7),
            (at == "leak" and "IDE" in str(ex), "IDE 配置泄露 — .vscode/sftp.json 含远程服务器连接信息", 7),
            # 云资产
            (at == "cloud" and "public_bucket" in str(ex), f"公开 S3 Bucket — 可直接读取/写入对象，含敏感数据", 10),
            (at == "cloud" and "restricted_bucket" in str(ex), f"受限 S3 Bucket（403）— 命名泄露内部架构，建议验证 GetObject 权限", 6),
            (at == "cloud" and "cert_cloud" in str(ex), f"云服务证书关联 — 发现 {prov} 相关域名", 5),
            (at == "cloud", f"云资产 — 指向 {prov or '未知服务'}，可能含公开资源", 4),
            # 漏洞
            (at == "vuln" and sev == "critical", f"Critical CVE — {ex.get('name', '')}，可被直接利用", 10),
            (at == "vuln" and sev == "high", f"High CVE — {ex.get('name', '')}，高概率利用", 8),
            (at == "vuln", f"漏洞发现 — {ex.get('name', '')}，需验证", 6),
            # 敏感服务
            (at == "sensitive", f"敏感服务 {ex.get('service', '')} 端口 {ex.get('port', '')} — 需进一步探测", 5),
            # API
            (at == "api", f"API 端点 — {ex.get('endpoint', ex.get('type', ''))}，可能暴露敏感操作", 4),
            # 其他高价值
            (at == "vulnerable", f"{ex.get('description', '未授权访问')}", 7),
            (at == "leak", f"信息泄露 — {ex.get('type', typ)}", 5),
        ]
        for condition, reason, score in rules:
            if condition:
                return reason, score
        return f"{at} 类型资产，值得关注", 3

    def _sev_badge(sev):
        m = {"critical": ("#dc3545", "CRITICAL"), "high": ("#fd7e14", "HIGH"),
             "medium": ("#ffc107", "MEDIUM"), "low": ("#6c757d", "LOW"), "info": ("#17a2b8", "INFO")}
        return m.get(sev, ("#6c757d", sev.upper()[:4]))

    # ---- 数据准备 ----
    assets = db.get_all_assets()
    count = db.get_asset_count()
    total = sum(count.values())
    logs = db.get_logs()
    target = db.target_root
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    for a in assets:
        if isinstance(a.get("extra"), str):
            try:
                a["extra"] = json.loads(a["extra"])
            except json.JSONDecodeError:
                a["extra"] = {}

    # 资产分类：高价值 vs 噪音
    high_value_types = {"vulnerable", "leak", "cloud", "sensitive", "api", "vuln", "favicon_hash",
                        "wayback_interesting", "robots_disallow", "tech_header", "third_party", "email"}
    noise_types = {"cidr"}  # 大量但无直接攻击价值

    high_assets = [a for a in assets if a["asset_type"] in high_value_types]
    noise_assets = [a for a in assets if a["asset_type"] in noise_types]
    mid_assets = [a for a in assets if a["asset_type"] not in high_value_types and a["asset_type"] not in noise_types]

    from collections import defaultdict
    grouped_mid = defaultdict(list)
    for a in mid_assets:
        grouped_mid[a["asset_type"]].append(a)

    # 给高价值资产打分排序
    scored = []
    for a in high_assets:
        reason, score = _why(a)
        scored.append((score, reason, a))
    scored.sort(key=lambda x: -x[0])

    # collector 状态
    agent_status = {}
    for l in logs:
        agent_status[l["agent_name"]] = l
    ok = sum(1 for v in agent_status.values() if v["status"] == "success")
    fail = sum(1 for v in agent_status.values() if v["status"] not in ("success", "skipped"))
    skip = sum(1 for v in agent_status.values() if v["status"] == "skipped")

    # ---- 构建 HTML ----
    html = f"""<!DOCTYPE html>
<html lang="zh-CN"><head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0">
<title>INTERSCAN Report — {_e(target)}</title>
<style>
*{{margin:0;padding:0;box-sizing:border-box}}
body{{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;background:#f0f2f5;color:#1a1a2e;line-height:1.5}}
.container{{max-width:1200px;margin:0 auto;padding:20px}}
.header{{background:linear-gradient(135deg,#0d1117,#161b22);color:#fff;padding:28px 28px 22px;border-radius:14px;margin-bottom:20px}}
.header h1{{font-size:24px;margin-bottom:4px;font-weight:700}}
.header h1 span{{color:#58a6ff}}
.header .meta{{color:#8b949e;font-size:13px;margin-top:2px}}
.header .bar{{display:flex;gap:10px;margin-top:14px;flex-wrap:wrap}}
.header .bar a{{background:#238636;color:#fff;text-decoration:none;padding:6px 16px;border-radius:6px;font-size:13px;font-weight:600}}
.header .bar a.csv-btn{{background:#1f6feb}}
.header .bar a:hover{{opacity:.85}}

.stats{{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:10px;margin-bottom:18px}}
.stat-card{{background:#fff;padding:16px;border-radius:10px;text-align:center;box-shadow:0 1px 4px rgba(0,0,0,.05)}}
.stat-card .num{{font-size:26px;font-weight:700}}
.stat-card .label{{font-size:11px;color:#6b7280;margin-top:3px;text-transform:uppercase;letter-spacing:.4px}}
.green{{color:#059669}}.red{{color:#dc2626}}.blue{{color:#2563eb}}.orange{{color:#ea580c}}

.section{{background:#fff;border-radius:10px;padding:22px 26px;margin-bottom:16px;box-shadow:0 1px 4px rgba(0,0,0,.05)}}
.section h2{{font-size:17px;margin-bottom:14px;padding-bottom:8px;border-bottom:2px solid #e5e7eb;display:flex;align-items:center;gap:8px}}
.section h2 .cnt{{font-size:12px;color:#6b7280;font-weight:400;margin-left:auto}}

/* 高价值表格 */
.hv-table{{width:100%;border-collapse:collapse;font-size:13px}}
.hv-table th{{text-align:left;padding:10px 10px;background:#f9fafb;border-bottom:2px solid #d1d5db;font-weight:600;white-space:nowrap}}
.hv-table td{{padding:9px 10px;border-bottom:1px solid #f3f4f6;vertical-align:top}}
.hv-table tr:hover td{{background:#f0f7ff}}
.hv-table .score{{text-align:center;font-weight:700;font-size:16px}}
.hv-table .asset{{font-family:'SF Mono',Menlo,monospace;font-size:12px;word-break:break-all;max-width:250px}}
.hv-table .why{{font-size:12px;color:#4b5563;max-width:350px}}
.hv-table .evidence{{font-size:11px;color:#9ca3af;max-width:200px;word-break:break-all}}

/* 中等价值 — 折叠 */
.collapse{{cursor:pointer;user-select:none}}
.collapse h3{{font-size:14px;padding:8px 12px;background:#f3f4f6;border-radius:6px;display:flex;align-items:center;gap:8px;margin-bottom:4px}}
.collapse h3:hover{{background:#e5e7eb}}
.collapse h3 .arrow{{transition:transform .2s;display:inline-block;font-size:10px}}
.collapse .body{{display:none;padding:6px 0}}
.collapse.open .body{{display:block}}
.collapse.open h3 .arrow{{transform:rotate(90deg)}}
.mid-card{{padding:6px 10px;font-size:12px;border-bottom:1px solid #f3f4f6;font-family:'SF Mono',Menlo,monospace}}
.mid-card .mid-extra{{color:#9ca3af;font-size:11px;margin-left:8px}}

/* Collector 表 */
.col-table{{width:100%;border-collapse:collapse;font-size:13px}}
.col-table th{{text-align:left;padding:7px 10px;background:#f9fafb;border-bottom:2px solid #d1d5db;font-weight:600}}
.col-table td{{padding:6px 10px;border-bottom:1px solid #f3f4f6}}
.ok{{color:#059669;font-weight:600}}.fail{{color:#dc2626;font-weight:600}}.skip{{color:#d1d5db}}

.badge{{display:inline-block;padding:2px 8px;border-radius:10px;color:#fff;font-size:11px;font-weight:600;margin-right:4px}}
.footer{{text-align:center;color:#d1d5db;font-size:11px;padding:16px}}

/* 噪音资产 — 一行统计 */
.noise-line{{font-size:12px;color:#9ca3af;padding:4px 0}}
</style></head><body><div class="container">

<div class="header">
<h1>⚡ INTERSCAN <span>v2.0</span> 资产扫描报告</h1>
<div class="meta">Target: {_e(target)} · 生成时间: {now} · 总资产: {total}</div>
<div class="bar">
    <a href="javascript:void(0)" onclick="exportCSV()" class="csv-btn">📥 导出高价值资产 CSV</a>
    <a href="javascript:void(0)" onclick="copyTable()">📋 复制高价值表格</a>
    <a href="javascript:void(0)" onclick="expandAll()">📂 展开全部</a>
</div>
</div>

<div class="stats">
<div class="stat-card"><div class="num blue">{total}</div><div class="label">总资产</div></div>
<div class="stat-card"><div class="num green">{ok}</div><div class="label">成功</div></div>
<div class="stat-card"><div class="num red">{fail}</div><div class="label">失败</div></div>
<div class="stat-card"><div class="num">{skip}</div><div class="label">跳过/未开始</div></div>
<div class="stat-card"><div class="num orange">{len(scored)}</div><div class="label">高价值资产</div></div>
</div>

<div class="section">
<h2>📋 Collector 执行状态 <span class="cnt">{ok}/{ok+fail+skip} 成功</span></h2>
<table class="col-table">
<tr><th>Collector</th><th>状态</th><th>摘要</th></tr>"""

    for agent, info in sorted(agent_status.items()):
        st = info["status"]
        cls = "ok" if st == "success" else ("fail" if st == "failed" else "skip")
        icon = {"success": "✓", "failed": "✗", "skipped": "−", "running": "⏳"}.get(st, "?")
        html += f'<tr><td>{_e(agent)}</td><td class="{cls}">{icon} {st}</td><td>{_e((info.get("summary") or "")[:100])}</td></tr>\n'
    html += "</table></div>\n"

    # ---- 高价值资产表格 ----
    if scored:
        html += f"""<div class="section" id="high-value">
<h2>🚨 高价值资产 — 优先排查 <span class="cnt">{len(scored)} 条，按攻击价值排序</span></h2>
<table class="hv-table" id="hvTable">
<thead><tr><th style="width:40px">#</th><th style="width:50px">评分</th><th>资产</th><th style="width:80px">类型</th><th style="width:60px">严重</th><th>为什么重要</th><th>证据 / 备注</th></tr></thead>
<tbody>"""
        for i, (score, reason, a) in enumerate(scored, 1):
            ex = a.get("extra", {}) or {}
            sev = ex.get("severity", "")
            color, label = _sev_badge(sev) if sev else ("","")
            atype = a["asset_type"]
            typ = ex.get("type", "") or ex.get("service", "") or ex.get("waf", "")
            provider = ex.get("provider", "")

            # 证据摘要
            evidence_parts = []
            for k, v in ex.items():
                if k in ("severity", "type", "provider", "note", "description"):
                    continue
                vs = str(v)[:100]
                if vs:
                    evidence_parts.append(f"{k}: {vs}")
            evidence = " · ".join(evidence_parts[:3]) if evidence_parts else ex.get("description", "")[:150]

            # 评分颜色
            sc = "#dc2626" if score >= 9 else ("#ea580c" if score >= 7 else ("#eab308" if score >= 5 else "#6b7280"))

            html += f"""<tr>
<td>{i}</td>
<td class="score" style="color:{sc}">{score}/10</td>
<td class="asset">{_e(a['asset_value'][:120])}</td>
<td><span class="badge" style="background:#6b7280">{_e(atype)}</span></td>
<td>{f'<span class="badge" style="background:{color}">{label}</span>' if sev else '−'}</td>
<td class="why">{_e(reason)}</td>
<td class="evidence">{_e(evidence)}</td>
</tr>\n"""
        html += "</tbody></table></div>\n"

    # ---- 中等价值资产（折叠） ----
    html += """<div class="section">
<h2>📦 一般资产 — 按类型分组 <span class="cnt">点击展开</span></h2>
"""
    skipped_noise = len(noise_assets)
    if skipped_noise:
        html += f'<div class="noise-line">已折叠 {skipped_noise} 条低价值资产（CIDR/IP段等），可通过 JSON 导出查看完整数据</div>'

    for atype in sorted(grouped_mid.keys()):
        items = grouped_mid[atype]
        html += f'<div class="collapse"><h3 onclick="this.parentElement.classList.toggle(\'open\')"><span class="arrow">▶</span> {_e(atype)} ({len(items)})</h3><div class="body">'
        for a in items[:100]:  # 限制每个类型最多 100 条，防止撑破页面
            ex = a.get("extra", {}) or {}
            extra_str = " · ".join(f"{k}: {str(v)[:80]}" for k, v in ex.items() if v)[:120]
            html += f'<div class="mid-card">{_e(a["asset_value"][:150])}<span class="mid-extra">{_e(extra_str)}</span></div>'
        if len(items) > 100:
            html += f'<div class="mid-card" style="color:#9ca3af">... 还有 {len(items)-100} 条，导出 JSON 查看完整数据</div>'
        html += "</div></div>"
    html += "</div>\n"

    # ---- JS: 导出 + 复制 ----
    csv_rows = []
    for s, r, a in scored:
        ex = a.get("extra", {}) or {}
        csv_rows.append({
            "score": s, "asset": a["asset_value"][:200], "type": a["asset_type"],
            "severity": ex.get("severity", ""), "why": r,
            "evidence": (ex.get("description", "") or "")[:200],
        })
    html += f"""<script>
const CSV_DATA = {json.dumps(csv_rows, ensure_ascii=False)};

function exportCSV(){{
    let csv='\\uFEUF评分,资产,类型,严重程度,为什么重要,证据\\n';
    CSV_DATA.forEach(r=>{{
        let row=[r.score,r.asset,r.type,r.severity,r.why.replace(/,/g,';'),r.evidence.replace(/,/g,';')];
        csv+=row.map(v=>'"'+v.replace(/"/g,'""')+'"').join(',')+'\\n';
    }});
    let b=new Blob([csv],{{type:'text/csv;charset=utf-8'}});
    let a=document.createElement('a');a.href=URL.createObjectURL(b);a.download='{_e(target)}_high_value.csv';a.click();
}}

function copyTable(){{
    let rows=Array.from(document.querySelectorAll('#hvTable tr'));
    let text=rows.map(r=>Array.from(r.querySelectorAll('td,th')).map(c=>c.textContent.trim()).join('\\t')).join('\\n');
    navigator.clipboard.writeText(text).then(()=>alert('表格已复制到剪贴板（可直接粘贴到 Excel）'));
}}

function expandAll(){{
    document.querySelectorAll('.collapse').forEach(c=>c.classList.add('open'));
}}
</script>"""

    html += f"""<div class="footer">
Generated by INTERSCAN v2.0 · {now} · Report for {_e(target)}
</div></div></body></html>"""

    os.makedirs(os.path.dirname(out_path) or ".", exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as f:
        f.write(html)
    print(f"HTML report saved to: {out_path}")


def main():
    parser = argparse.ArgumentParser(description="interscan 报告生成器")
    parser.add_argument("--target", required=True)
    parser.add_argument("--db", required=True)
    parser.add_argument("--mode", choices=["stats", "json", "markdown", "html"], default="stats")
    parser.add_argument("--out", default="")
    parser.add_argument("--open", action="store_true", help="生成后用浏览器打开")
    args = parser.parse_args()

    db = Database(args.db, args.target)

    if args.mode == "stats":
        mode_stats(db)
    elif args.mode == "json":
        out = args.out or f"output/{args.target}_assets.json"
        mode_json(db, out)
    elif args.mode == "markdown":
        out = args.out or f"output/{args.target}_report.md"
        mode_markdown(db, out)
    elif args.mode == "html":
        out = args.out or f"output/{args.target}_report.html"
        mode_html(db, out)
        if args.open:
            import webbrowser
            webbrowser.open(f"file://{os.path.abspath(out)}")

    db.close()


if __name__ == "__main__":
    main()
