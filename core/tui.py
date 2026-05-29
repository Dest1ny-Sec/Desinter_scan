"""
终端 UI 抽象层 — Rich 实时进度 + 纯文本降级

自动检测 rich 是否可用，不可用则降级为带颜色码的纯文本。
所有 UI 更新都通过这个模块，调用方不需要关心 rich 是否存在。

环境变量:
  INTERSCAN_NO_RICH=1  强制纯文本模式
"""
import os
import sys
import time
from datetime import datetime

# ---- Rich 可用性检测 ----
_RICH = False
if os.environ.get("INTERSCAN_NO_RICH") != "1":
    try:
        from rich.console import Console
        from rich.progress import (
            Progress, SpinnerColumn, BarColumn, TextColumn, TimeElapsedColumn,
            MofNCompleteColumn,
        )
        from rich.table import Table
        from rich.panel import Panel
        from rich.live import Live
        from rich.text import Text
        from rich import box
        from rich.layout import Layout
        _RICH = True
    except ImportError:
        pass


# ==================== 颜色常量（Rich 和纯文本共用）====================

SEVERITY_COLORS = {
    "critical": "bold red",
    "high": "red",
    "medium": "yellow",
    "low": "dim",
    "info": "blue",
}

# ANSI 降级色（纯文本模式）
ANSI = {
    "red": "\033[31m",
    "green": "\033[32m",
    "yellow": "\033[33m",
    "blue": "\033[34m",
    "magenta": "\033[35m",
    "cyan": "\033[36m",
    "bold": "\033[1m",
    "dim": "\033[2m",
    "reset": "\033[0m",
}


# ==================== TerminalUI ====================

class TerminalUI:
    """统一终端 UI：Rich 主模式 + 纯文本降级"""

    def __init__(self, target: str, use_rich: bool = True):
        self.target = target
        self.use_rich = use_rich and _RICH
        self.start_time = time.time()

        if self.use_rich:
            self.console = Console()
            self._live: "Live | None" = None
            self._progress: "Progress | None" = None
            self._collector_rows: dict[str, str] = {}  # agent -> rendered row
            self._alert_lines: list[str] = []
            self._status_lines: list[str] = []
        else:
            self.console = None

    # ---- Banner ----

    def show_banner(self, agents_count: int, phases_summary: str):
        if self.use_rich:
            banner = Panel(
                f"[bold cyan]INTERSCAN v2.0[/]\n"
                f"[dim]Target:[/] {self.target}\n"
                f"[dim]Agents:[/] {agents_count} collectors",
                title="⚡ Multi-Agent Recon Engine",
                border_style="cyan",
                padding=(1, 2),
            )
            self.console.print(banner)
        else:
            print(f"\n{ANSI['bold']}{ANSI['cyan']}{'='*60}{ANSI['reset']}")
            print(f"{ANSI['bold']}  INTERSCAN v2.0 — 多 Agent 并发信息收集{ANSI['reset']}")
            print(f"  Target: {self.target}  |  Agents: {agents_count}")
            print(f"{ANSI['cyan']}{'='*60}{ANSI['reset']}\n")

    # ---- 阶段标题 ----

    def phase_header(self, phase_name: str, desc: str, total: int):
        if self.use_rich:
            self.console.print(f"\n[bold magenta]▸ {phase_name}[/] {desc} [dim]({total} collectors)[/]")
        else:
            print(f"\n{ANSI['bold']}{ANSI['magenta']}▸ {phase_name}{ANSI['reset']} {desc} ({total} collectors)")

    # ---- Collector 日志 ----

    def collector_log(self, agent: str, message: str):
        """collector 内部实时日志"""
        ts = datetime.now().strftime("%H:%M:%S")
        if self.use_rich:
            if self._live and self._live.is_started:
                self._status_lines.append(f"[dim][{ts}][/] [{agent}] {message}")
                if len(self._status_lines) > 20:
                    self._status_lines = self._status_lines[-20:]
            else:
                self.console.print(f"[dim][{ts}][/] [cyan]{agent}[/] {message}")
        else:
            print(f"[{ts}] [{agent}] {message}", file=sys.stderr, flush=True)

    def collector_start(self, agent: str, phase: str, position: str = ""):
        ts = datetime.now().strftime("%H:%M:%S")
        if self.use_rich:
            self.console.print(f"[dim][{ts}][/] [cyan]{agent}[/] [yellow]⏳ 启动中...[/]")
        else:
            print(f"[{ts}] [{phase}] {agent} {position} {ANSI['yellow']}⏳{ANSI['reset']}",
                  file=sys.stderr, flush=True)

    def collector_done(self, agent: str, status: str, elapsed: float, summary: str, new: int):
        ts = datetime.now().strftime("%H:%M:%S")
        if self.use_rich:
            color = {"ok": "green", "success": "green", "failed": "red", "timeout": "red",
                     "error": "red", "skipped": "dim"}.get(status, "white")
            icon = {"ok": "✓", "success": "✓", "failed": "✗", "timeout": "⏱", "error": "✗",
                    "skipped": "−"}.get(status, "?")
            new_str = f" +{new}" if new else ""
            self.console.print(
                f"[dim][{ts}][/] [{color}]{icon} {agent}[/] "
                f"[dim]({elapsed:.0f}s)[/] — {summary[:80]}{new_str}"
            )
        else:
            icon = {"ok": "✓", "success": "✓", "failed": "✗", "skipped": "−"}.get(status, "?")
            print(f"[{ts}] {icon} {agent} ({elapsed:.0f}s) — {summary}", file=sys.stderr, flush=True)

    # ---- 实时告警 ----

    def alert(self, alert: dict):
        sev = alert.get("severity", "high").upper()
        desc = alert.get("description", "")
        asset = alert.get("asset", "")
        if self.use_rich:
            color = SEVERITY_COLORS.get(sev.lower(), "white")
            self.console.print(f"  [{color}]★ [{sev}] {asset} — {desc}[/]")
        else:
            ansi_color = {"CRITICAL": ANSI["red"] + ANSI["bold"], "HIGH": ANSI["red"],
                          "MEDIUM": ANSI["yellow"]}.get(sev, ANSI["reset"])
            print(f"  {ansi_color}★ [{sev}] {asset} — {desc}{ANSI['reset']}", file=sys.stderr, flush=True)

    # ---- 最终汇总 ----

    def finish(self, all_results: list[dict], asset_counts: dict, issued_alerts: list[dict],
               total_elapsed: float, db_path: str):
        """打印最终汇总表格"""
        if self.use_rich:
            self._render_rich_summary(all_results, asset_counts, issued_alerts, total_elapsed, db_path)
        else:
            self._render_plain_summary(all_results, asset_counts, issued_alerts, total_elapsed, db_path)

    def _render_rich_summary(self, results, counts, alerts, elapsed, db_path):
        # 扫描摘要
        ok = sum(1 for r in results if r.get("status") in ("ok", "success"))
        fail = sum(1 for r in results if r.get("status") not in ("ok", "success", "skipped"))
        total_assets = sum(counts.values())

        summary_text = (
            f"[bold]Target:[/] {self.target}\n"
            f"[bold]Duration:[/] {elapsed:.0f}s  |  "
            f"[bold]Assets:[/] {total_assets}  |  "
            f"[green]✓ {ok} success[/]  [red]✗ {fail} failed[/]"
        )
        self.console.print(Panel(summary_text, title="📊 Scan Complete", border_style="green"))

        # Collector 结果表
        tbl = Table(title="Collector Results", box=box.ROUNDED)
        tbl.add_column("Agent", style="cyan")
        tbl.add_column("Status")
        tbl.add_column("Elapsed", justify="right")
        tbl.add_column("New", justify="right")
        tbl.add_column("Summary", max_width=50)

        for r in sorted(results, key=lambda x: x.get("agent", "")):
            agent = r.get("agent", "?")
            status = r.get("status", "?")
            elapsed_s = r.get("elapsed", 0)
            new = r.get("new_assets", 0)
            summary = r.get("summary", "")[:50]

            color = {"ok": "green", "success": "green", "failed": "red",
                     "timeout": "red", "error": "red", "skipped": "dim"}.get(status, "white")
            icon = {"ok": "✓", "success": "✓", "failed": "✗", "timeout": "⏱", "error": "✗",
                    "skipped": "−"}.get(status, "?")

            tbl.add_row(agent, f"[{color}]{icon} {status}[/]", f"{elapsed_s:.0f}s",
                        str(new) if new else "−", summary)

        self.console.print(tbl)

        # 资产类型表
        if counts:
            atbl = Table(title="Assets by Type", box=box.SIMPLE)
            atbl.add_column("Type", style="cyan")
            atbl.add_column("Count", justify="right")
            for atype, cnt in sorted(counts.items(), key=lambda x: -x[1]):
                atbl.add_row(atype, str(cnt))
            self.console.print(atbl)

        # 告警
        if alerts:
            self.console.print(Panel(
                "\n".join(f"[{SEVERITY_COLORS.get(a.get('severity', 'high'), 'white')}]"
                          f"★ [{a.get('severity', 'high').upper()}] {a.get('asset', '')[:80]}[/]"
                          for a in alerts[:10]),
                title=f"🚨 Alerts ({len(alerts)})",
                border_style="red",
            ))

        # 下一步提示
        self.console.print(f"\n[dim]  ★ 导出报告: python3 -m core.reporter --target {self.target} --db {db_path} --mode json[/]")

    def _render_plain_summary(self, results, counts, alerts, elapsed, db_path):
        ok = sum(1 for r in results if r.get("status") in ("ok", "success"))
        fail = sum(1 for r in results if r.get("status") not in ("ok", "success", "skipped"))
        total_assets = sum(counts.values())

        print(f"\n{ANSI['bold']}{'='*60}{ANSI['reset']}")
        print(f"  收集完成！耗时 {elapsed:.0f}s")
        print(f"  总资产数: {total_assets}  |  Collector: {ok} 成功, {fail} 失败")
        for atype, cnt in sorted(counts.items(), key=lambda x: -x[1]):
            print(f"  {atype:20s} → {cnt}")
        print(f"{ANSI['bold']}{'='*60}{ANSI['reset']}")

        # Collector 结果
        print(f"\n{ANSI['bold']}Collector Results:{ANSI['reset']}")
        for r in sorted(results, key=lambda x: x.get("agent", "")):
            status = r.get("status", "?")
            icon = {"ok": "✓", "success": "✓", "failed": "✗", "skipped": "−"}.get(status, "?")
            color = {"ok": ANSI["green"], "success": ANSI["green"], "failed": ANSI["red"],
                     "error": ANSI["red"], "timeout": ANSI["red"]}.get(status, "")
            print(f"  {color}{icon} {r.get('agent', '?')}{ANSI['reset']} "
                  f"({r.get('elapsed', 0):.0f}s) — {r.get('summary', '')[:60]}")

        # 告警
        if alerts:
            print(f"\n{ANSI['bold']}★ 告警 ({len(alerts)}):{ANSI['reset']}")
            for a in alerts[:10]:
                sev = a.get("severity", "high").upper()
                ac = {"CRITICAL": ANSI['red'] + ANSI['bold'], "HIGH": ANSI['red'],
                      "MEDIUM": ANSI['yellow']}.get(sev, "")
                print(f"  {ac}[{sev}] {a.get('asset', '')}{ANSI['reset']}")
                print(f"    → {a.get('description', '')}")

    # ---- 简单日志（向后兼容 core.utils.log） ----

    @staticmethod
    def plain_log(msg: str):
        """纯文本日志，始终输出到 stderr"""
        ts = datetime.now().strftime("%H:%M:%S")
        print(f"[{ts}] {msg}", file=sys.stderr, flush=True)
