"""
实时扫描状态文件 — 原子写入 JSON，终端崩溃也不丢进度

用法：
  writer = StatusFile("example.com")
  writer.start_scan(agents_list)
  writer.collector_start("subdomain", "Phase1")
  writer.collector_finish("subdomain", "ok", 12.5, "found 42 domains", 42)
  writer.add_alert({"severity": "critical", "asset": "54.23.x.x:6379", "description": "Redis unauth"})
  writer.finish()
"""
import json
import os
import threading
import tempfile
from datetime import datetime


class StatusFile:
    """线程安全的扫描状态文件（原子写入）"""

    def __init__(self, target: str):
        self.target = target
        os.makedirs("output", exist_ok=True)
        self.path = f"output/{target}_scan_status.json"
        self._lock = threading.Lock()
        self.state = {
            "target": target,
            "status": "preparing",
            "started_at": None,
            "updated_at": None,
            "phases": {
                "Phase1": {"status": "pending", "total": 0, "done": 0},
                "Phase2": {"status": "pending", "total": 0, "done": 0},
                "Phase3": {"status": "pending", "total": 0, "done": 0},
                "Phase4": {"status": "pending", "total": 0, "done": 0},
            },
            "collectors": {},
            "alerts": [],
            "asset_counts": {},
            "elapsed_seconds": 0,
        }

    def _write(self):
        """原子写入：写临时文件 → rename"""
        self.state["updated_at"] = datetime.now().isoformat()
        try:
            fd, tmp = tempfile.mkstemp(suffix=".json", dir="output")
            with os.fdopen(fd, "w") as f:
                json.dump(self.state, f, ensure_ascii=False, indent=2)
            os.replace(tmp, self.path)
        except Exception:
            pass  # 写状态文件失败不影响扫描

    def start_scan(self, phases: dict[str, list[str]]):
        """
        phases: {"Phase1": ["enterprise", ...], "Phase2": [...], ...}
        """
        with self._lock:
            self.state["status"] = "running"
            self.state["started_at"] = datetime.now().isoformat()
            for phase_name, agents in phases.items():
                if phase_name in self.state["phases"]:
                    self.state["phases"][phase_name]["total"] = len(agents)
                    self.state["phases"][phase_name]["status"] = "pending"
                for agent in agents:
                    self.state["collectors"][agent] = {
                        "status": "pending",
                        "phase": phase_name,
                        "elapsed": 0,
                        "summary": "",
                        "new_assets": 0,
                    }
            self._write()

    def phase_start(self, phase_name: str):
        with self._lock:
            if phase_name in self.state["phases"]:
                self.state["phases"][phase_name]["status"] = "running"
            self._write()

    def collector_start(self, agent: str):
        with self._lock:
            if agent in self.state["collectors"]:
                self.state["collectors"][agent]["status"] = "running"
            self._write()

    def collector_finish(self, agent: str, status: str, elapsed: float, summary: str, new_assets: int):
        with self._lock:
            if agent in self.state["collectors"]:
                c = self.state["collectors"][agent]
                c["status"] = status
                c["elapsed"] = round(elapsed, 1)
                c["summary"] = summary
                c["new_assets"] = new_assets
                # 更新 phase 完成计数
                phase = c.get("phase", "")
                if phase in self.state["phases"]:
                    self.state["phases"][phase]["done"] += 1
                    if self.state["phases"][phase]["done"] >= self.state["phases"][phase]["total"]:
                        self.state["phases"][phase]["status"] = "done"
            self._write()

    def add_alert(self, alert: dict):
        with self._lock:
            self.state["alerts"].append({
                "severity": alert.get("severity", "high"),
                "asset": alert.get("asset", ""),
                "description": alert.get("description", ""),
                "agent": alert.get("agent", ""),
                "time": datetime.now().isoformat(),
            })
            self._write()

    def update_asset_counts(self, counts: dict):
        with self._lock:
            self.state["asset_counts"] = counts
            self._write()

    def set_elapsed(self, seconds: float):
        with self._lock:
            self.state["elapsed_seconds"] = round(seconds, 1)
            self._write()

    def finish(self, cancelled: bool = False):
        with self._lock:
            self.state["status"] = "cancelled" if cancelled else "done"
            # 标记未开始 phase 的完成
            for p in self.state["phases"].values():
                if p["status"] == "running":
                    p["status"] = "done"
                elif p["status"] == "pending":
                    p["status"] = "skipped"
            self._write()

    @staticmethod
    def read(target: str) -> dict | None:
        """读取已有状态文件，不存在返回 None"""
        path = f"output/{target}_scan_status.json"
        if not os.path.exists(path):
            return None
        try:
            with open(path) as f:
                return json.load(f)
        except Exception:
            return None

    @staticmethod
    def print_status(target: str):
        """CLI --status 输出"""
        data = StatusFile.read(target)
        if not data:
            print(f"未找到 {target} 的扫描状态文件")
            return

        print(f"\n{'='*50}")
        print(f"  Scan Status: {data['target']}")
        print(f"  State: {data['status']}  |  Elapsed: {data.get('elapsed_seconds', 0):.0f}s")
        print(f"{'='*50}\n")

        for phase_name in ["Phase1", "Phase2", "Phase3", "Phase4"]:
            p = data["phases"].get(phase_name)
            if not p or p["total"] == 0:
                continue
            bar = "█" * p["done"] + "░" * (p["total"] - p["done"])
            print(f"  {phase_name}: [{bar}] {p['done']}/{p['total']} ({p['status']})")

        print(f"\n  Collectors:")
        for name, c in sorted(data["collectors"].items()):
            icon = {"success": "✓", "failed": "✗", "running": "⏳", "pending": "○", "skipped": "−"}.get(c["status"], "?")
            color = {"success": "\033[32m", "failed": "\033[31m", "running": "\033[33m"}.get(c["status"], "")
            reset = "\033[0m" if color else ""
            print(f"    {color}{icon} {name}{reset} ({c['status']}) {c['elapsed']}s — {c['summary'][:60]}")

        if data.get("alerts"):
            print(f"\n  Alerts ({len(data['alerts'])}):")
            for a in data["alerts"][-5:]:
                print(f"    ★ [{a['severity'].upper()}] {a['asset']} — {a['description']}")

        if data.get("asset_counts"):
            print(f"\n  Assets:")
            for atype, cnt in sorted(data["asset_counts"].items(), key=lambda x: -x[1]):
                print(f"    {atype:20s} → {cnt}")
        print()
