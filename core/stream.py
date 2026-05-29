"""
流式子进程管理器 — 替代 subprocess.run(capture_output=True)

实时输出子进程 stdout/stderr，同时捕获最后的 JSON 结果行。
"""
import subprocess
import sys
import json
import time
import select
import os


class StreamedProcess:
    """
    运行子进程并实时流式输出。

    工作方式：
    - 用 Popen 启动，stdout=PIPE, stderr=PIPE
    - 用 select/poll 逐行读取
    - 以 "{" 开头且能被 json.loads() 解析的行 → 存储为 potential result
    - 其他行 → 实时写入 stderr（或通过 callback）
    - 超时后 SIGTERM → 等 3s → SIGKILL
    """

    def __init__(self, cmd: list[str], label: str = "", timeout: int = 600,
                 on_line: callable = None, on_alert: callable = None):
        self.cmd = cmd
        self.label = label
        self.timeout = timeout
        self.on_line = on_line      # 每行回调: fn(line: str, is_stderr: bool)
        self.on_alert = on_alert    # 告警行回调: fn(alert: dict)

    def run(self) -> dict:
        """运行并返回解析后的结果字典"""
        start = time.time()

        try:
            proc = subprocess.Popen(
                self.cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                bufsize=1,  # 行缓冲
                preexec_fn=os.setpgrp if sys.platform != "win32" else None,  # 进程组，便于 kill
            )
        except FileNotFoundError:
            return {"status": "error", "agent": self.label, "error": f"python not found: {self.cmd[:2]}",
                    "elapsed": 0}
        except Exception as e:
            return {"status": "error", "agent": self.label, "error": str(e)[:200], "elapsed": 0}

        stdout_lines: list[str] = []
        stderr_lines: list[str] = []
        json_result = None
        deadline = time.time() + self.timeout

        # 用 select 同时监听 stdout 和 stderr
        fds = {proc.stdout: ("stdout", proc.stdout), proc.stderr: ("stderr", proc.stderr)}
        readable_fds = [proc.stdout, proc.stderr]

        while readable_fds:
            remaining = max(0.1, deadline - time.time())
            if remaining <= 0:
                # 超时
                self._kill_proc(proc)
                elapsed = time.time() - start
                return {"status": "timeout", "agent": self.label, "elapsed": round(elapsed, 1)}

            try:
                ready, _, _ = select.select(readable_fds, [], [], min(1.0, remaining))
            except (ValueError, OSError):
                break

            for f in ready:
                line = f.readline()
                if not line:
                    # EOF on this fd
                    readable_fds.remove(f)
                    continue

                line = line.rstrip("\n").rstrip("\r")
                if not line:
                    continue

                if f is proc.stdout:
                    stdout_lines.append(line)
                    # 尝试解析 JSON 行
                    stripped = line.strip()
                    if stripped.startswith("{") and stripped.endswith("}"):
                        try:
                            parsed = json.loads(stripped)
                            if "status" in parsed and "agent" in parsed:
                                json_result = parsed  # 始终保留最后一条
                        except json.JSONDecodeError:
                            pass
                    # 回调
                    if self.on_line:
                        self.on_line(line, False)
                    else:
                        print(f"  {line}", file=sys.stderr, flush=True)
                else:
                    # stderr
                    stderr_lines.append(line)
                    if self.on_line:
                        self.on_line(line, True)
                    else:
                        print(f"  {line}", file=sys.stderr, flush=True)

        # 进程自然结束
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self._kill_proc(proc)

        elapsed = time.time() - start

        if json_result:
            json_result["elapsed"] = round(elapsed, 1)
            json_result["agent"] = json_result.get("agent", self.label)
            return json_result

        # 没有 JSON 结果 — 构建一个
        result = {
            "status": "unknown",
            "agent": self.label,
            "elapsed": round(elapsed, 1),
        }
        # 检查 stderr 是否有失败标志
        stderr_combined = "\n".join(stderr_lines)
        if proc.returncode and proc.returncode != 0:
            result["status"] = "error"
            result["error"] = stderr_combined[:300] if stderr_combined else f"exit code {proc.returncode}"
        elif stderr_combined:
            # 尝试从 stderr 最后几行提取摘要
            for line in reversed(stderr_lines):
                if "[DONE]" in line or "[FAIL]" in line:
                    result["status"] = "ok" if "[DONE]" in line else "failed"
                    result["summary"] = line.split("-", 1)[-1].strip() if "-" in line else ""
                    break

        return result

    @staticmethod
    def _kill_proc(proc: subprocess.Popen):
        """优雅 killing"""
        try:
            if sys.platform != "win32":
                os.killpg(os.getpgid(proc.pid), 15)  # SIGTERM to group
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    os.killpg(os.getpgid(proc.pid), 9)  # SIGKILL
            else:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass
