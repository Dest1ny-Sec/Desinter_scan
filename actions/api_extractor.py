"""
api_extractor — Swagger/API 文档发现时提取全部接口
触发条件: source_leak 发现 /v3/api-docs 或 /api-docs
动作: 下载 OpenAPI/Swagger JSON 并提取所有端点、参数、认证信息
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
    parser.add_argument("--asset", required=True, help="API docs URL")
    args = parser.parse_args()

    client = httpx.Client(timeout=15, verify=False, follow_redirects=True)
    url = args.asset

    resp = client.get(url, headers={"Accept": "application/json"})
    if not resp or resp.status_code != 200:
        print(json.dumps({"status": "fail", "reason": f"HTTP {resp.status_code if resp else 'timeout'}"}))
        return

    try:
        spec = resp.json()
    except Exception:
        print(json.dumps({"status": "fail", "reason": "not valid JSON"}))
        return

    # OpenAPI v3
    endpoints = []
    if "paths" in spec:
        for path, methods in spec["paths"].items():
            for method, details in methods.items():
                if method.upper() in ("GET", "POST", "PUT", "DELETE", "PATCH"):
                    endpoint = {
                        "method": method.upper(),
                        "path": path,
                        "summary": details.get("summary", "")[:120],
                        "tags": details.get("tags", []),
                        "auth_required": _check_auth(details),
                        "params": list(details.get("parameters", [])),
                    }
                    endpoints.append(endpoint)

    # 提取需要认证的端点 → 可能可绕过
    unauth_endpoints = [e for e in endpoints if not e["auth_required"]]
    admin_endpoints = [e for e in endpoints if any(
        t in str(e.get("tags", [])).lower() for t in ["admin", "user", "auth", "manage", "config"]
    )]

    # 提取 servers (可能暴露内网地址)
    servers = spec.get("servers", [])
    internal_servers = [s for s in servers if re.search(r'(192\.168\.|10\.\d|172\.1[6-9]|internal|localhost)', s.get("url", ""))]

    output = {
        "status": "ok",
        "action": "api_extractor",
        "spec_version": "3.x" if "openapi" in spec else ("2.x" if "swagger" in spec else "unknown"),
        "total_endpoints": len(endpoints),
        "unauth_endpoints": len(unauth_endpoints),
        "admin_endpoints": len(admin_endpoints),
        "internal_servers": [s.get("url") for s in internal_servers],
        "high_value_paths": [e["path"] for e in admin_endpoints[:20]],
        "summary": f"提取 {len(endpoints)} 个接口 | 无需认证:{len(unauth_endpoints)} | 管理接口:{len(admin_endpoints)}"
    }
    print(json.dumps(output, ensure_ascii=False))


def _check_auth(details: dict) -> bool:
    """检查端点是否需要认证"""
    if details.get("security"):
        return True
    desc = json.dumps(details).lower()
    auth_keywords = ["auth", "token", "bearer", "api_key", "apikey", "authorization", "login", "authenticate"]
    return any(k in desc for k in auth_keywords)


if __name__ == "__main__":
    main()
