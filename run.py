#!/usr/bin/env python3
"""
interscan — 多 Agent 并发信息收集系统

并行策略：
  Phase 1 (串行, 有依赖): enterprise → subdomain → dns_enum → asn_bgp → cdn_ip → cloud_assets
  Phase 2 (串行): port_scan → network_space
  Phase 3 (全并发): http_probe, waf_detect, dir_scan, cms_finger, source_leak, js_api, crawler, mobile, github_leak, nuclei_scan, wayback_history, site_metadata, api_probe, legacy_hunter

CLI:
  python run.py --target example.com          # 分段扫描
  python run.py --target example.com --flat   # 全并发
  python run.py --target example.com --status # 查看扫描进度
  python run.py --check-tools                 # 环境检测
"""
import argparse
import sys
import os
import time
import signal
from concurrent.futures import ThreadPoolExecutor, as_completed

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from core.db import Database
from core.utils import log as plain_log, tool_available
from core.callbacks import dispatch_callbacks
from core.stream import StreamedProcess
from core.status import StatusFile
from core.tui import TerminalUI


# ==================== Phase 定义 ====================

PHASE_1 = ["enterprise", "subdomain", "dns_enum", "asn_bgp", "cdn_ip", "cloud_assets"]
PHASE_2 = ["port_scan", "network_space"]
PHASE_3 = [
    "http_probe", "waf_detect", "dir_scan", "cms_finger",
    "source_leak", "js_api", "crawler", "mobile", "github_leak",
    "nuclei_scan", "wayback_history", "site_metadata", "api_probe",
    "legacy_hunter",
]
PHASE_4 = ["screenshot"]

ALL_PHASES = PHASE_1 + PHASE_2 + PHASE_3 + PHASE_4

PHASE_META = {
    "Phase1": ("资产发现", "串行 — 构建基础资产库"),
    "Phase2": ("服务探测", "串行 — 识别开放端口与服务"),
    "Phase3": ("深度扫描", f"{len(PHASE_3)} 个 Collector 全并发"),
    "Phase4": ("增强扫描", "截图"),
}

# ---- 优雅停机 ----
_shutdown_requested = False


def _sigint_handler(signum, frame):
    global _shutdown_requested
    if _shutdown_requested:
        print("\n[!] 强制退出...", file=sys.stderr)
        os._exit(1)
    _shutdown_requested = True
    print("\n[!] 收到 Ctrl+C，正在优雅停机（再次 Ctrl+C 强制退出）...", file=sys.stderr)


signal.signal(signal.SIGINT, _sigint_handler)


# ==================== 核心函数 ====================

def run_collector(agent: str, target: str, db_path: str, tui: TerminalUI | None = None) -> dict:
    """流式运行单个 collector，实时输出到终端"""
    cmd = [sys.executable, "-m", f"collectors.{agent}", "--target", target, "--db", db_path]

    def _on_line(line: str, is_stderr: bool):
        if tui:
            tui.collector_log(agent, line)
        else:
            tag = f"[{agent}]"
            print(f"  {tag} {line}", file=sys.stderr, flush=True)

    proc = StreamedProcess(cmd, label=agent, timeout=600, on_line=_on_line)
    result = proc.run()
    return result


def run_phase_serial(agents: list[str], target: str, db_path: str, phase: str,
                     tui: TerminalUI, status: StatusFile, pool=None) -> list[dict]:
    """串行执行一组 collector"""
    global _shutdown_requested
    results = []
    total = len(agents)

    desc, _ = PHASE_META.get(phase, (phase, ""))
    tui.phase_header(phase, desc, total)
    status.phase_start(phase)

    for i, agent in enumerate(agents):
        if _shutdown_requested:
            plain_log(f"[SKIP] {agent} — 用户中断")
            break

        tui.collector_start(agent, phase, f"({i + 1}/{total})")
        status.collector_start(agent)

        result = run_collector(agent, target, db_path, tui)
        results.append(result)

        st = result.get("status", "?")
        summary = result.get("summary", "")
        alerts = result.get("alerts", [])
        new_assets = result.get("new_assets", 0)
        elapsed = result.get("elapsed", 0)

        tui.collector_done(agent, st, elapsed, summary, new_assets)
        status.collector_finish(agent, st, elapsed, summary, new_assets)

        for alert in alerts:
            tui.alert(alert)
            status.add_alert(alert)

        if alerts and pool:
            try:
                triggered = dispatch_callbacks(alerts, target, db_path, pool)
                for action in triggered:
                    plain_log(f"  ↳ 触发回调: {action}")
            except Exception:
                pass

    return results


def run_phase_parallel(agents: list[str], target: str, db_path: str, phase: str,
                       tui: TerminalUI, status: StatusFile, max_workers: int = 8,
                       pool=None) -> list[dict]:
    """并发执行一组 collector"""
    global _shutdown_requested
    results = []
    total = len(agents)

    desc, _ = PHASE_META.get(phase, (phase, ""))
    tui.phase_header(phase, desc, total)
    status.phase_start(phase)

    for agent in agents:
        tui.collector_start(agent, phase, "")

    with ThreadPoolExecutor(max_workers=min(max_workers, total)) as executor:
        futures = {
            executor.submit(run_collector, agent, target, db_path, tui): agent
            for agent in agents
        }
        completed = 0
        for future in as_completed(futures):
            agent = futures[future]
            completed += 1
            try:
                result = future.result()
            except Exception as e:
                result = {"status": "error", "agent": agent, "error": str(e)[:200], "elapsed": 0}
            results.append(result)

            st = result.get("status", "?")
            summary = result.get("summary", "")
            alerts = result.get("alerts", [])
            new_assets = result.get("new_assets", 0)
            elapsed = result.get("elapsed", 0)

            tui.collector_done(agent, st, elapsed, summary, new_assets)
            status.collector_start(agent)
            status.collector_finish(agent, st, elapsed, summary, new_assets)

            for alert in alerts:
                tui.alert(alert)
                status.add_alert(alert)

            if alerts:
                try:
                    triggered = dispatch_callbacks(alerts, target, db_path, executor)
                    for action in triggered:
                        plain_log(f"  ↳ 触发回调: {action}")
                except Exception:
                    pass

            if _shutdown_requested:
                # 取消未完成的 futures
                for f in futures:
                    if not f.done():
                        f.cancel()
                break

    return results


# ==================== 主入口 ====================

def main():
    parser = argparse.ArgumentParser(description="interscan — 多 Agent 并发信息收集系统")
    parser.add_argument("--target", default="", help="目标主域名")
    parser.add_argument("--db", help="数据库路径（默认 output/<target>.db）")
    parser.add_argument("--agents", help="指定 collector（逗号分隔），全并发执行")
    parser.add_argument("--skip-phase3", action="store_true", help="跳过 Phase 3 深度扫描")
    parser.add_argument("--phase4", action="store_true", help="启用 Phase 4（screenshot）")
    parser.add_argument("--check-tools", action="store_true", help="检查外部工具和 Python 依赖")
    parser.add_argument("--resume", action="store_true", help="断点续扫（跳过已完成的 collector）")
    parser.add_argument("--flat", action="store_true", help="全并发模式：所有 agent 同时运行")
    parser.add_argument("--status", action="store_true", help="查看已有扫描进度")
    parser.add_argument("--deep", action="store_true", help="深度模式：DNS爆破8000条 + 全端口 + 大字典 + 全量 nuclei（默认快速模式）")

    args = parser.parse_args()
    target = args.target
    db_path = args.db or f"output/{target}.db"

    # ---- 查看扫描状态 ----
    if args.status:
        if not target:
            print("错误: --status 需要 --target 参数")
            return
        StatusFile.print_status(target)
        return

    # ---- 工具检测 ----
    if args.check_tools:
        tui = TerminalUI("check", use_rich=False)
        print("\n外部工具检测:")
        for tool in ["python3", "subfinder", "nmap", "masscan", "whatweb",
                      "dirsearch", "ffuf", "amass", "gowitness", "nuclei"]:
            status = "✓ 已安装" if tool_available(tool) else "✗ 未安装"
            print(f"  {tool:15s} {status}")

        print("\nPython 依赖检测:")
        py_packages = [
            ("PyYAML", "yaml"), ("dnspython", "dns"), ("whois", "whois"),
            ("httpx", "httpx"), ("mmh3", "mmh3"), ("tldextract", "tldextract"),
            ("requests", "requests"), ("rich", "rich"),
        ]
        for name, mod in py_packages:
            try:
                __import__(mod)
                print(f"  {name:20s} ✓ 已安装")
            except ImportError:
                print(f"  {name:20s} ✗ 未安装")

        # 字典文件检测
        print("\n字典文件检测:")
        dict_files = ["subdomains.txt", "directories.txt", "directories_medium.txt",
                       "directories_large.txt", "directories_vulns.txt"]
        for df in dict_files:
            path = f"data/{df}"
            if os.path.exists(path):
                size = os.path.getsize(path)
                print(f"  {df:30s} ✓ ({size:,} bytes)")
            else:
                print(f"  {df:30s} ✗ 缺失")

        print(f"\n  Phase 1: {', '.join(PHASE_1)}")
        print(f"  Phase 2: {', '.join(PHASE_2)}")
        print(f"  Phase 3 (并发): {', '.join(PHASE_3)}")
        print(f"  Phase 4 (可选): {', '.join(PHASE_4)}")
        return

    if not target:
        print("错误: 需要 --target 参数，例如 --target example.com")
        print("环境检测: python3 run.py --check-tools")
        return

    # ---- 初始化 ----
    # 深度模式
    if args.deep:
        os.environ["INTERSCAN_DEEP"] = "1"
        plain_log("[Deep] 深度扫描模式：DNS爆破8000条 + 全端口 + 大字典")
    else:
        plain_log("[Fast] 快速模式（默认）：DNS爆破2000条 + Top端口 + 中字典。加 --deep 切换深度模式")

    # 代理池
    if os.environ.get("INTERSCAN_PROXY_ENABLE") == "1":
        from core.proxy_pool import init_proxy_pool
        proxy_type = os.environ.get("INTERSCAN_PROXY_TYPE", "socks5")
        pool = init_proxy_pool(enable=True, proxy_type=proxy_type)
        if pool and len(pool) > 0:
            plain_log(f"[Proxy] 代理池就绪: {len(pool)} 个可用代理 ({proxy_type})")
        else:
            plain_log("[Proxy] 代理池为空，将使用直连")

    # TUI（自动检测 rich）
    tui = TerminalUI(target)

    # 状态文件
    status = StatusFile(target)

    # 确定要运行的 agents
    if args.agents:
        agents_to_run = [a.strip() for a in args.agents.split(",")]
    else:
        agents_to_run = PHASE_1 + PHASE_2 + PHASE_3
        if args.phase4:
            agents_to_run += PHASE_4
        if args.skip_phase3:
            agents_to_run = [a for a in agents_to_run if a not in PHASE_3]

    # 断点续扫
    if args.resume:
        db = Database(db_path, target)
        before = len(agents_to_run)
        agents_to_run = [a for a in agents_to_run if not db.agent_finished(a)]
        db.close()
        if not agents_to_run:
            plain_log("所有 collector 已完成，无需续扫")
            return
        plain_log(f"[Resume] 跳过 {before - len(agents_to_run)} 个已完成, "
                  f"剩余 {len(agents_to_run)} 个")

    # 构建 phase 映射
    phase_map: dict[str, list[str]] = {}
    for name, agent_list in [("Phase1", PHASE_1), ("Phase2", PHASE_2),
                              ("Phase3", PHASE_3), ("Phase4", PHASE_4)]:
        phase_agents = [a for a in agents_to_run if a in agent_list]
        if phase_agents:
            phase_map[name] = phase_agents

    # 如果是 --flat 或 --agents，所有 agent 归入 FLAT phase
    flat_mode = args.flat or bool(args.agents)
    if flat_mode:
        phase_map = {"FLAT": agents_to_run}

    # 初始化状态文件
    status.start_scan(phase_map)

    # Banner
    tui.show_banner(len(agents_to_run), ", ".join(f"{k}({len(v)})" for k, v in phase_map.items()))

    # ---- 执行扫描 ----
    start_time = time.time()
    all_results: list[dict] = []
    shared_pool = ThreadPoolExecutor(max_workers=min(12, len(agents_to_run) + 4))

    if flat_mode:
        results = run_phase_parallel(agents_to_run, target, db_path, "FLAT",
                                     tui, status, pool=shared_pool)
        all_results.extend(results)
    else:
        for phase_name, agents in list(phase_map.items()):
            if _shutdown_requested:
                break

            if phase_name in ("Phase1", "Phase2"):
                results = run_phase_serial(agents, target, db_path, phase_name,
                                           tui, status, pool=shared_pool)
            else:
                results = run_phase_parallel(agents, target, db_path, phase_name,
                                             tui, status, pool=shared_pool)
            all_results.extend(results)

        # Phase 4 只串行就行
        if "Phase4" in phase_map and not _shutdown_requested:
            results = run_phase_serial(phase_map["Phase4"], target, db_path, "Phase4",
                                       tui, status, pool=shared_pool)
            all_results.extend(results)

    # 更新状态文件
    total_elapsed = round(time.time() - start_time, 1)
    db = Database(db_path, target)
    counts = db.get_asset_count()
    status.update_asset_counts(counts)
    status.set_elapsed(total_elapsed)
    status.finish(cancelled=_shutdown_requested)

    shared_pool.shutdown(wait=True)

    # ---- 最终汇总 ----
    # 收集所有告警
    issued_alerts: list[dict] = []
    for r in all_results:
        issued_alerts.extend(r.get("alerts", []))

    tui.finish(all_results, counts, issued_alerts, total_elapsed, db_path)

    # ---- 自动生成 HTML 报告 ----
    from core.reporter import mode_html
    html_path = f"output/{target}_report.html"
    try:
        mode_html(db, html_path)
        tui.plain_log(f"HTML 报告已生成: {html_path}")
    except Exception:
        pass

    db.close()

    if _shutdown_requested:
        tui.plain_log(f"扫描已取消。进度已保存到 output/{target}_scan_status.json")


if __name__ == "__main__":
    main()
