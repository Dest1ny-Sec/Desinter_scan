"""
sftp_extractor — IDE 配置泄露时提取远程连接信息
触发条件: source_leak 发现 .vscode/sftp.json /.idea/deployment.xml 等 IDE 配置文件
动作: 解析 SFTP/SSH/FTP 连接信息（主机、端口、用户、密钥路径）
"""
import sys
import os
import json
import re
import httpx

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def main():
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--target", required=True)
    parser.add_argument("--db", required=True)
    parser.add_argument("--asset", required=True)
    args = parser.parse_args()

    client = httpx.Client(timeout=10, verify=False, follow_redirects=True)
    resp = client.get(args.asset)
    if not resp or resp.status_code != 200:
        print(json.dumps({"status": "fail", "reason": f"HTTP {resp.status_code if resp else 'timeout'}"}))
        return

    text = resp.text
    url_lower = args.asset.lower()
    findings = {}

    # VS Code SFTP 插件配置
    if "sftp.json" in url_lower or ".vscode" in url_lower:
        try:
            cfg = json.loads(text)
            if isinstance(cfg, dict):
                for key in ("host", "name", "protocol"):
                    if key in cfg:
                        findings[key] = str(cfg[key])[:100]
                for key in ("username", "user"):
                    if key in cfg:
                        findings["username"] = str(cfg[key])[:50]
                if "port" in cfg:
                    findings["port"] = cfg["port"]
                if "remotePath" in cfg or "remote_path" in cfg:
                    findings["remote_path"] = str(cfg.get("remotePath") or cfg.get("remote_path", ""))[:200]
                if "privateKeyPath" in cfg or "private_key_path" in cfg:
                    findings["private_key_path"] = str(cfg.get("privateKeyPath") or cfg.get("private_key_path", ""))[:200]
                if "passphrase" in cfg:
                    findings["has_passphrase"] = True
        except json.JSONDecodeError:
            pass

    # JetBrains WebDeployment 配置
    if "deployment" in url_lower or ".idea" in url_lower:
        # XML 解析
        for tag in ["host", "port", "username", "rootPath", "webServerRootUrl"]:
            m = re.search(rf'<{tag}[^>]*>([^<]+)</{tag}>', text, re.IGNORECASE)
            if m:
                findings[tag.lower()] = m.group(1).strip()[:200]

        # SSH 配置
        ssh_match = re.findall(r'<(?:ssh-config|SSHConfig)>([^<]*)</(?:ssh-config|SSHConfig)>', text, re.IGNORECASE)
        if ssh_match:
            findings["ssh_config"] = ssh_match[0][:300]

    # .ssh/config 泄露
    if "ssh/config" in url_lower or url_lower.endswith("config"):
        hosts = re.findall(r'Host\s+(\S+)[\s\S]*?HostName\s+(\S+)', text, re.IGNORECASE)
        if hosts:
            findings["ssh_hosts"] = [{"alias": h[0], "hostname": h[1]} for h in hosts[:20]]
        users = re.findall(r'^\s*User\s+(\S+)', text, re.MULTILINE | re.IGNORECASE)
        if users:
            findings["ssh_users"] = list(set(users))[:10]
        identity_files = re.findall(r'IdentityFile\s+(.+)', text, re.MULTILINE | re.IGNORECASE)
        if identity_files:
            findings["ssh_keys"] = [f.strip() for f in identity_files[:10]]

    output = {
        "status": "ok" if findings else "partial",
        "action": "sftp_extractor",
        "findings": findings,
        "summary": _summary(findings)
    }
    print(json.dumps(output, ensure_ascii=False))


def _summary(f: dict) -> str:
    parts = []
    if "host" in f:
        parts.append(f"连接:{f['host']}" + (f":{f['port']}" if "port" in f else ""))
    if "ssh_hosts" in f:
        parts.append(f"SSH主机:{len(f['ssh_hosts'])}")
    if "username" in f:
        parts.append(f"用户:{f['username']}")
    if "private_key_path" in f:
        parts.append("含密钥路径")
    return " | ".join(parts) if parts else "IDE配置可访问但未提取到连接信息"


if __name__ == "__main__":
    main()
