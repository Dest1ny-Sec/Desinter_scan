"""
phpinfo_extractor — phpinfo 页面发现时提取敏感信息
触发条件: source_leak 发现 phpinfo() 输出页面
动作: 解析 phpinfo 提取内网IP、DOCUMENT_ROOT、DB密码、模块列表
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
    findings = {}

    # 提取内网 IP
    private_ips = set(re.findall(r'(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})', text))
    if private_ips:
        findings["internal_ips"] = list(private_ips)[:20]

    # 提取路径信息
    for key in ["DOCUMENT_ROOT", "SERVER_ADMIN", "SERVER_ADDR", "SERVER_NAME",
                "SCRIPT_FILENAME", "TEMP", "TMPDIR", "OPEN_BASEDIR"]:
        m = re.search(rf'<td[^>]*>{key}\s*</td>\s*<td[^>]*>([^<]+)</td>', text, re.IGNORECASE)
        if m:
            findings[key.lower()] = m.group(1).strip()

    # 提取 DB 配置
    db_keys = {
        "DB_HOST": "mysql_host", "DB_NAME": "mysql_db", "DB_USER": "mysql_user",
        "DB_PASSWORD": "mysql_pass", "MYSQL_HOST": "mysql_host",
        "REDIS_HOST": "redis_host", "REDIS_PORT": "redis_port",
    }
    for key, mapped in db_keys.items():
        m = re.search(rf'<td[^>]*>{key}\s*</td>\s*<td[^>]*>([^<]+)</td>', text, re.IGNORECASE)
        if m:
            val = m.group(1).strip()
            if val and val not in ("no value", "无值"):
                findings[mapped] = val

    # 提取模块列表
    modules_match = re.findall(r'<td[^>]*>(\w+)</td>\s*<td[^>]*>enabled</td>', text, re.IGNORECASE)
    if modules_match:
        interesting = ["redis", "memcache", "mongodb", "xdebug", "swoole", "imap", "ldap", "ssh2"]
        found = [m for m in modules_match if m.lower() in interesting]
        if found:
            findings["interesting_modules"] = found

    # 提取 disable_functions
    m = re.search(r'<td[^>]*>disable_functions\s*</td>\s*<td[^>]*>([^<]*)</td>', text, re.IGNORECASE)
    if m:
        val = m.group(1).strip()
        if val and val != "no value":
            findings["disable_functions"] = val[:500]

    output = {
        "status": "ok" if findings else "partial",
        "action": "phpinfo_extractor",
        "findings": findings,
        "summary": _summary(findings)
    }
    print(json.dumps(output, ensure_ascii=False))


def _summary(f: dict) -> str:
    parts = []
    if "mysql_host" in f:
        parts.append(f"MYSQL:{f['mysql_host']}")
    if "internal_ips" in f:
        parts.append(f"内网IP:{len(f['internal_ips'])}")
    if "document_root" in f:
        parts.append(f"路径:{f['document_root']}")
    return " | ".join(parts) if parts else "phpinfo 可访问但未提取到关键信息"


if __name__ == "__main__":
    main()
