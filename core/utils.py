import re
import sys
import json
import socket
import hashlib
import random
import subprocess
import ipaddress
from urllib.parse import urlparse
import dns.resolver

# ---- 全局 DNS 解析器 ----
_dns_resolver = dns.resolver.Resolver()
_dns_resolver.timeout = 5
_dns_resolver.lifetime = 10
_dns_resolver.nameservers = ["8.8.8.8", "1.1.1.1", "114.114.114.114"]

USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:126.0) Gecko/20100101 Firefox/126.0",
]


def random_ua() -> str:
    return random.choice(USER_AGENTS)


# ---- 域名标准化 ----
def normalize_domain(domain: str) -> str:
    """去除协议、路径、端口，只留纯域名"""
    domain = domain.strip().lower()
    if "://" in domain:
        domain = urlparse(domain).hostname or domain
    domain = domain.split(":")[0].split("/")[0]
    return domain.strip(".")


def extract_root_domain(domain: str) -> str:
    """提取主域名（注册域名）example.com"""
    from tldextract import extract
    parts = extract(domain)
    return f"{parts.domain}.{parts.suffix}"


# ---- DNS 解析 ----
def resolve_a(domain: str) -> list[str]:
    """解析 A 记录"""
    try:
        answers = _dns_resolver.resolve(domain, "A")
        return [str(r) for r in answers]
    except Exception:
        return []


def resolve_cname(domain: str) -> str | None:
    try:
        answers = _dns_resolver.resolve(domain, "CNAME")
        return str(answers[0]).rstrip(".")
    except Exception:
        return None


def reverse_ip(ip: str) -> str | None:
    """PTR 反查"""
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return None


# ---- IP 工具 ----
# 知名 CDN ASN 编号
CDN_ASNS = {
    16509, 14618, 13335, 15133, 20940, 21342, 2906, 24940,
    35994, 32787, 19551, 54113, 60068, 43350, 55256, 20189,
    40302, 46489, 36351, 20950, 45343, 45102, 49846, 20346,
    43519, 7725, 45115,
}


def is_cdn_ip(ip: str, cname: str | None = None) -> bool:
    """CDN 判断：CNAME 特征 + 知名 CDN 前缀匹配"""
    if cname:
        cdn_keywords = [
            "cdn", "cloudfront", "akamai", "fastly", "cloudflare",
            "chinacache", "wangsu", "cdnnet", "qiniucdn", "aliyuncs",
            "lxdns", "kunlun", "cdn77", "keycdn", "stackpath",
            "azureedge", "azurefd", "edgekey", "edgesuite",
        ]
        if any(k in cname for k in cdn_keywords):
            return True
    # IP-based: 知名 CDN 前缀范围
    if ip:
        cdn_prefixes = [
            "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
            "104.16.0.0/13", "104.24.0.0/14", "108.162.192.0/18",
            "131.0.72.0/22", "141.101.64.0/18", "162.158.0.0/15",
            "172.64.0.0/13", "173.245.48.0/20", "188.114.96.0/20",
            "190.93.240.0/20", "197.234.240.0/22", "198.41.128.0/17",
            "199.27.128.0/21",  # Cloudflare
            "13.32.0.0/15", "13.35.0.0/16", "13.224.0.0/14",
            "13.249.0.0/16", "18.64.0.0/14", "18.154.0.0/15",
            "18.238.0.0/15", "52.46.0.0/18", "52.84.0.0/15",
            "52.222.0.0/17", "54.182.0.0/16", "54.192.0.0/16",
            "54.230.0.0/16", "54.239.128.0/18", "143.204.0.0/16",  # CloudFront
        ]
        try:
            import ipaddress
            ip_obj = ipaddress.IPv4Address(ip)
            for cidr in cdn_prefixes:
                if ip_obj in ipaddress.IPv4Network(cidr):
                    return True
        except Exception:
            pass
    return False


def ip_to_cidr(ip: str, prefix: int = 24) -> str:
    """IP 转 C段"""
    try:
        net = ipaddress.IPv4Network(f"{ip}/{prefix}", strict=False)
        return str(net.network_address)
    except Exception:
        return ip


def expand_cidr(cidr: str) -> list[str]:
    """展开 C 段为 IP 列表"""
    try:
        return [str(ip) for ip in ipaddress.IPv4Network(cidr, strict=False)]
    except Exception:
        return []


# ---- 外部命令 ----
def run_cmd(cmd: list[str], timeout: int = 120) -> tuple[str, str, int]:
    """执行外部命令，返回 (stdout, stderr, returncode)"""
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.stdout, p.stderr, p.returncode
    except FileNotFoundError:
        return "", f"Command not found: {cmd[0]}", 127
    except subprocess.TimeoutExpired:
        return "", "Timeout", -1


def run_cmd_streaming(cmd: list[str], timeout: int = 120,
                      label: str = "", on_line=None) -> tuple[str, str, int]:
    """
    执行外部命令并实时流式输出 stdout/stderr。
    适用场景：masscan, nmap, nuclei, dirsearch, gowitness 等耗时工具。
    on_line(line: str, is_stderr: bool) — 每行回调，None 则直写 stderr。
    返回 (stdout, stderr, returncode)。
    """
    import sys as _sys
    import select as _select
    import os as _os

    all_stdout: list[str] = []
    all_stderr: list[str] = []

    try:
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
            preexec_fn=_os.setpgrp if _sys.platform != "win32" else None,
        )
    except FileNotFoundError:
        return "", f"Command not found: {cmd[0]}", 127

    try:
        readable = [proc.stdout, proc.stderr]
        while readable:
            try:
                ready, _, _ = _select.select(readable, [], [], 1.0)
            except (ValueError, OSError):
                break

            for f in ready:
                line = f.readline()
                if not line:
                    readable.remove(f)
                    continue
                line = line.rstrip("\n").rstrip("\r")
                if not line:
                    continue

                if f is proc.stdout:
                    all_stdout.append(line)
                else:
                    all_stderr.append(line)

                if on_line:
                    on_line(line, f is proc.stderr)
                else:
                    tag = f"[{label}]" if label else ""
                    print(f"  {tag} {line}", file=_sys.stderr, flush=True)

        proc.wait(timeout=min(timeout, 10))
    except subprocess.TimeoutExpired:
        try:
            if _sys.platform != "win32":
                _os.killpg(_os.getpgid(proc.pid), 15)
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    _os.killpg(_os.getpgid(proc.pid), 9)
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

    return "\n".join(all_stdout), "\n".join(all_stderr), proc.returncode


def tool_available(name: str) -> bool:
    """检查外部工具是否可用"""
    import shutil
    return shutil.which(name) is not None


# ---- JSON 输出 ----
def print_result(status: str, **kwargs):
    """标准化 JSON 摘要输出到 stdout"""
    out = {"status": status, **kwargs}
    print(json.dumps(out, ensure_ascii=False), flush=True)


def log(msg: str):
    """日志输出到 stderr"""
    from datetime import datetime
    ts = datetime.now().strftime("%H:%M:%S")
    print(f"[{ts}] {msg}", file=sys.stderr, flush=True)


# ---- HTTP 辅助 ----
def build_http_url(domain: str, scheme: str = "http") -> str:
    domain = normalize_domain(domain)
    return f"{scheme}://{domain}"


# ---- 文件工具 ----
def read_lines(path: str) -> list[str]:
    try:
        with open(path) as f:
            return [l.strip() for l in f if l.strip() and not l.startswith("#")]
    except FileNotFoundError:
        return []
