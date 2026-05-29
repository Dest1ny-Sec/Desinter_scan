"""
default_login_probe — 发现登录页时检测默认口令
触发条件: http_probe 发现 admin/login/dashboard 等页面
动作: 使用常见默认口令字典尝试登录
"""
import sys
import os
import json
import re
import httpx
from urllib.parse import urljoin, urlparse

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


# 常见默认口令（精简高频列表，避免暴力爆破被拦截）
DEFAULT_CREDS = [
    ("admin", "admin"),
    ("admin", "admin123"),
    ("admin", "123456"),
    ("admin", "password"),
    ("admin", "admin888"),
    ("admin", "admin@123"),
    ("root", "root"),
    ("root", "admin"),
    ("root", "123456"),
    ("test", "test"),
    ("test", "123456"),
    ("guest", "guest"),
    ("admin", ""),
    ("admin", "1"),
    ("sa", "sa"),
    ("admin", "admin123456"),
    ("system", "manager"),
    ("admin", "manager"),
    ("user", "user"),
    ("tomcat", "tomcat"),
    ("jenkins", "jenkins"),
    ("nacos", "nacos"),
]

# 登录成功特征
SUCCESS_SIGNS = [
    "登录成功", "欢迎", "dashboard", "welcome", "success", "退出",
    "logout", "管理后台", "控制台", "console", "home",
    "location.reload", "window.location", "redirect",
]


def main():
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--target", required=True)
    parser.add_argument("--db", required=True)
    parser.add_argument("--asset", required=True, help="登录页 URL")
    args = parser.parse_args()

    login_url = args.asset
    client = httpx.Client(timeout=10, verify=False, follow_redirects=False)

    # 1. 获取登录页 HTML，识别表单
    try:
        resp = client.get(login_url)
    except Exception:
        print(json.dumps({"status": "fail", "reason": "timeout"}))
        return

    if not resp or resp.status_code != 200:
        print(json.dumps({"status": "fail", "reason": f"HTTP {resp.status_code if resp else 'timeout'}"}))
        return

    html = resp.text[:20000]
    page_title = ""

    m = re.search(r'<title[^>]*>(.*?)</title>', html, re.IGNORECASE | re.DOTALL)
    if m:
        page_title = m.group(1).strip()[:100]

    # 2. 识别表单字段
    username_fields = re.findall(r'<input[^>]*\b(?:name|id)=["\']([^"\']*(?:user|name|login|email|account|username)[^"\']*)["\'][^>]*>', html, re.IGNORECASE)
    password_fields = re.findall(r'<input[^>]*\btype=["\']password["\'][^>]*\b(?:name|id)=["\']([^"\']*)["\']', html, re.IGNORECASE)
    form_action = ""

    m = re.search(r'<form[^>]*\baction=["\']([^"\']*)["\']', html, re.IGNORECASE)
    if m:
        form_action = urljoin(login_url, m.group(1))

    if not username_fields or not password_fields:
        # 没有明确表单，也许是一个简单的 HTTP Basic Auth
        pass
    if not form_action:
        form_action = login_url

    username_field = username_fields[0] if username_fields else "username"
    password_field = password_fields[0] if password_fields else "password"

    # 3. 获取失败特征（先试一个错误密码 → 看响应变化）
    wrong_resp = None
    wrong_len = 0
    try:
        wrong_resp = client.post(form_action, data={
            username_field: "____wrong____",
            password_field: "____wrong____"
        }, headers={"User-Agent": "Mozilla/5.0"})
        if wrong_resp:
            wrong_len = len(wrong_resp.text)
    except Exception:
        pass

    # 4. 尝试默认口令
    found = []
    tried = 0

    for user, pwd in DEFAULT_CREDS:
        if len(found) >= 2:  # 找到 2 组就停
            break
        tried += 1
        try:
            resp = client.post(form_action, data={
                username_field: user,
                password_field: pwd,
            }, headers={"User-Agent": "Mozilla/5.0"})
        except Exception:
            continue

        if not resp:
            continue

        text = resp.text
        new_len = len(text)

        # 判断成功：
        # a. 302/301 跳转（重定向到其他地方）
        # b. 响应长度显著变化（> 500B 差异）
        # c. 响应中包含成功特征
        if resp.status_code in (301, 302) and "/login" not in resp.headers.get("Location", "").lower():
            location = resp.headers.get("Location", "")
            found.append({
                "username": user,
                "password": pwd,
                "evidence": f"重定向 → {location[:100]}",
            })
        elif abs(new_len - wrong_len) > 500 and wrong_len > 0:
            found.append({
                "username": user,
                "password": pwd,
                "evidence": f"响应长度差异: {wrong_len} → {new_len}",
            })
        elif any(s in text.lower() for s in ["dashboard", "欢迎", "登录成功", "管理", "控制台"]):
            found.append({
                "username": user,
                "password": pwd,
                "evidence": "响应含成功特征",
            })

    output = {
        "status": "ok" if found else "partial",
        "action": "default_login_probe",
        "login_url": login_url,
        "page_title": page_title,
        "form_detected": bool(username_fields and password_fields),
        "tried": tried,
        "found": found,
        "summary": f"尝试 {tried} 组默认口令: 发现 {len(found)} 组有效" if found
                   else f"尝试 {tried} 组默认口令: 未发现弱口令"
    }
    print(json.dumps(output, ensure_ascii=False))


if __name__ == "__main__":
    main()
