"""
key_verifier — JS 中硬编码密钥时验证有效性
触发条件: js_api 发现 AK/SK/Bucket/Token
动作: 尝试验证云服务密钥是否有效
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
    parser.add_argument("--asset", required=True, help="密钥信息字符串")
    args = parser.parse_args()

    findings = {}

    # 提取密钥对
    ak_match = re.search(r'(?:AKIA|LTAI)[A-Za-z0-9]{16,}', args.asset)
    sk_match = re.search(r'(?:secret[_-]?key|SecretKey|secretAccessKey)\s*[:=]\s*[\'"]?([A-Za-z0-9+/=]{20,60})[\'"]?', args.asset, re.IGNORECASE)
    bucket_match = re.search(r'(?:bucket|BUCKET)\s*[:=]\s*[\'"]?([a-z0-9][a-z0-9.-]{2,62})[\'"]?', args.asset, re.IGNORECASE)
    token_match = re.search(r'(?:token|Token|access_token)\s*[:=]\s*[\'"]?([A-Za-z0-9._\-+/=]{20,200})[\'"]?', args.asset, re.IGNORECASE)

    if ak_match:
        ak = ak_match.group(0)
        findings["access_key_id"] = ak[:6] + "***" + ak[-4:]
        findings["key_type"] = "AWS" if ak.startswith("AKIA") else "Aliyun"

    if sk_match:
        sk = sk_match.group(1)
        findings["secret_key_found"] = True

    if bucket_match:
        bucket = bucket_match.group(1)
        findings["bucket"] = bucket

        # 尝试验证 S3 Bucket 是否公开且可写
        client = httpx.Client(timeout=10, verify=False)
        for url in [f"https://{bucket}.s3.amazonaws.com", f"https://s3.amazonaws.com/{bucket}"]:
            try:
                resp = client.get(url)
                if resp and resp.status_code in (200, 403):
                    findings["bucket_accessible"] = url
                    findings["bucket_status"] = resp.status_code
                    if resp.status_code == 200:
                        findings["bucket_public"] = True
                    break
            except Exception:
                pass

    if token_match:
        token = token_match.group(1)
        findings["token_found"] = True

        # 尝试验证 GitHub Token
        if token.startswith("ghp_") or token.startswith("github_pat_"):
            try:
                client = httpx.Client(timeout=10, verify=False)
                resp = client.get("https://api.github.com/user",
                                  headers={"Authorization": f"token {token}"})
                if resp and resp.status_code == 200:
                    user = resp.json().get("login", "?")
                    findings["github_token_valid"] = True
                    findings["github_user"] = user
                else:
                    findings["github_token_valid"] = False
            except Exception:
                pass

    output = {
        "status": "ok" if findings else "partial",
        "action": "key_verifier",
        "findings": findings,
        "summary": _summary(findings)
    }
    print(json.dumps(output, ensure_ascii=False))


def _summary(f: dict) -> str:
    parts = []
    if f.get("key_type"):
        parts.append(f"密钥类型:{f['key_type']}")
    if f.get("secret_key_found"):
        parts.append("含SK")
    if f.get("bucket"):
        parts.append(f"Bucket:{f['bucket']}({'公开' if f.get('bucket_public') else f.get('bucket_status','?')})")
    if f.get("github_token_valid"):
        parts.append(f"有效GitHub Token → {f.get('github_user','?')}")
    return " | ".join(parts) if parts else "未提取到有效密钥"


if __name__ == "__main__":
    main()
