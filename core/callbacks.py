"""
告警回调调度器 — 发现关键结果时自动触发跟进动作

原理：
  collector 返回告警 → 匹配回调规则 → spawn 轻量子进程执行跟进动作
  动作在后台并发执行，不阻塞主扫描流程
  token 零消耗 — 全程子进程，不涉及 Agent 上下文

不同于多 Agent：这是"事件驱动子进程"，不是每个 collector 都开 Agent
"""

# 告警关键词 → (动作脚本, 说明)
CALLBACK_RULES = {
    # 源码泄露 → 自动尝试 git clone 恢复
    ".git 源码泄露": ("git_cloner", "尝试恢复 Git 仓库源码"),
    # Swagger/API 文档 → 提取全部接口
    "Swagger/API 文档": ("api_extractor", "提取 Swagger 全部 API 端点"),
    # Druid 监控 → 提取 Session/数据源信息
    "Druid 监控": ("druid_prober", "提取 Druid Session 和数据源"),
    # phpinfo → 提取配置信息
    "phpinfo": ("phpinfo_extractor", "提取 PHP 配置与内网信息"),
    # 备份文件 → 尝试下载并提取
    "备份文件泄露": ("backup_grabber", "尝试下载备份文件"),
    # IDE 配置泄露 → 提取 SFTP/部署信息
    "IDE 配置泄露": ("sftp_extractor", "提取 SFTP 远程连接信息"),
    # JS 硬编码密钥 → 尝试验证
    "JS 中硬编码密钥": ("key_verifier", "验证提取到的密钥是否有效"),
    # 登录页 → 检测默认口令
    "interesting": ("default_login_probe", "检测管理后台默认口令"),
    # ThinkPHP → CVE 检测
    "ThinkPHP": ("thinkphp_check", "检测 ThinkPHP 已知漏洞"),
}


def try_callback(alert: dict, target: str, db_path: str, pool) -> str | None:
    """
    尝试匹配告警并执行回调动作。
    返回动作名称，或 None（无匹配/动作不存在/已执行过）。
    """
    desc = alert.get("description", "")
    asset = alert.get("asset", "")

    for keyword, (action, action_desc) in CALLBACK_RULES.items():
        if keyword not in desc:
            continue

        # 检查去重：同一个 asset+action 不重复执行
        db = _get_db(db_path, target)
        if db and db.action_done(asset, action):
            continue

        if db:
            db.action_log(asset, action, "queued")

        # spawn 子进程（非阻塞）
        _spawn_action(action, target, db_path, asset, pool, action_desc)
        return action

    return None


def _get_db(db_path, target):
    """懒加载 DB 连接（用于去重查询）"""
    try:
        from core.db import Database
        return Database(db_path, target)
    except Exception:
        return None


def _spawn_action(action: str, target: str, db_path: str, asset: str, pool, desc: str):
    """在线程池中异步启动回调动作"""
    import subprocess, sys, os

    def run_action():
        script_path = os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))),  # core/ → project root/
            "actions", f"{action}.py"
        )
        if not os.path.exists(script_path):
            return

        try:
            proc = subprocess.run(
                [sys.executable, script_path, "--target", target,
                 "--db", db_path, "--asset", asset],
                capture_output=True, text=True, timeout=120
            )
            result = proc.stdout.strip()
            if result:
                # 记录结果到 DB
                db = _get_db(db_path, target)
                if db:
                    db.action_log(asset, action, "done", result[:500])
        except subprocess.TimeoutExpired:
            pass
        except Exception:
            pass

    if pool:
        pool.submit(run_action)


def dispatch_callbacks(alerts: list[dict], target: str, db_path: str, pool) -> list[str]:
    """
    批量处理告警，返回触发的动作列表。
    在 run_phase_serial/parallel 的告警循环中调用。
    """
    triggered = []
    for alert in alerts:
        action = try_callback(alert, target, db_path, pool)
        if action:
            triggered.append(action)
    return triggered
