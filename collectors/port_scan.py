"""
④ 端口扫描 — 增强版
- masscan 全端口 (1-65535)
- UDP Top 200 端口
- 敏感服务针对性探测（未授权访问检测）
"""
from collectors.base import BaseCollector
from core.utils import log, run_cmd_streaming, tool_available

# 敏感服务及其探测方式
SENSITIVE_SERVICE_PROBES = {
    22: "SSH",
    23: "Telnet",
    3389: "RDP",
    5900: "VNC",
    6379: "Redis",
    27017: "MongoDB",
    27018: "MongoDB",
    9200: "Elasticsearch",
    9300: "Elasticsearch",
    11211: "Memcached",
    5432: "PostgreSQL",
    3306: "MySQL",
    1433: "MSSQL",
    1521: "Oracle",
    2181: "Zookeeper",
    2375: "Docker API",
    2376: "Docker TLS",
    6443: "K8s API",
    8080: "K8s/HTTP",
    8443: "K8s/HTTPS",
    9090: "Prometheus",
    3000: "Grafana",
    5601: "Kibana",
    15672: "RabbitMQ Mgmt",
    25672: "RabbitMQ",
    5672: "RabbitMQ",
    61613: "ActiveMQ",
    61616: "ActiveMQ",
    8161: "ActiveMQ Mgmt",
    8500: "Consul",
    8200: "Vault",
    4000: "Mongo Express",
    9000: "Portainer",
    9092: "Kafka",
    8083: "Kafka Connect",
    8086: "InfluxDB",
    8088: "InfluxDB",
    873: "Rsync",
    2049: "NFS",
    3260: "iSCSI",
    161: "SNMP",
    162: "SNMP Trap",
    389: "LDAP",
    636: "LDAPS",
    623: "IPMI",
    5901: "VNC",
    6000: "X11",
    8009: "AJP",
    4848: "GlassFish",
    5555: "ADB",
    5556: "ADB",
    7001: "WebLogic",
    7002: "WebLogic",
    8888: "Jupyter",
}


class PortScanCollector(BaseCollector):
    def run_impl(self) -> str:
        ips = self.db.get_asset_values("ip")
        if not ips:
            ips = self.db.get_asset_values("ip_cdn")
        if not ips:
            return "无可用 IP"

        full_scan = self._cfg("full_scan", False) or self._cfg("deep", False)
        rate = self._cfg("rate", 3000)
        open_count = 0

        has_masscan = tool_available("masscan")
        has_nmap = tool_available("nmap")
        scan_method = ("masscan" if has_masscan else ("nmap" if has_nmap else "socket"))

        for ip in ips[:30]:
            ports = []

            if has_masscan:
                ports = self._masscan_scan(ip, full_scan, rate)
            elif has_nmap:
                ports = self._nmap_scan(ip, full_scan)
            else:
                ports = self._socket_scan(ip)

            # UDP 扫描
            if has_nmap:
                udp_ports = self._nmap_udp(ip)
                ports.extend([(p, s, "udp") for p, s in udp_ports])

            for port, svc, proto in ports:
                self._save_port(ip, port, svc, proto)
                open_count += 1

                if port in SENSITIVE_SERVICE_PROBES:
                    self._probe_sensitive_service(ip, port, SENSITIVE_SERVICE_PROBES[port], proto)

        return f"扫描 {len(ips[:30])} 个 IP ({scan_method}), 发现 {open_count} 个开放端口"

    def _masscan_scan(self, ip: str, full: bool, rate: int) -> list:
        port_range = "1-65535" if full else "1-10000"
        self.log(f"masscan {ip} ports {port_range}")
        out, err, rc = run_cmd_streaming(
            ["masscan", ip, "-p", port_range, "--rate", str(rate), "--wait", "30", "-oJ", "-"],
            timeout=300
        )
        ports = []
        for line in out.splitlines():
            line = line.strip()
            if line.startswith("{") and line.endswith("}"):
                try:
                    import json
                    entry = json.loads(line)
                    port = entry.get("ports", [{}])[0].get("port", 0)
                    if port:
                        ports.append((port, "unknown", "tcp"))
                except Exception:
                    pass

        if ports and tool_available("nmap"):
            self.log(f"nmap -sV {ip} ({len(ports)} ports)")
            port_list = ",".join(str(p) for p, _, _ in ports)
            svc_ports = self._nmap_service_scan(ip, port_list)
            return svc_ports or ports
        return ports

    def _nmap_scan(self, ip: str, full: bool) -> list:
        port_args = ["-p-"] if full else ["--top-ports", "3000"]
        port_label = "-p-" if full else "--top-ports 3000"
        self.log(f"nmap {ip} {port_label}")
        out, err, rc = run_cmd_streaming(
            ["nmap", "-T4", *port_args, "--open", "-oG", "-", ip], timeout=300
        )
        return self._parse_nmap(out)

    def _nmap_udp(self, ip: str) -> list:
        self.log(f"nmap UDP {ip}")
        out, err, rc = run_cmd_streaming(
            ["nmap", "-sU", "-T4", "--top-ports", "200", "--open", "-oG", "-", ip],
            timeout=120
        )
        return self._parse_nmap(out)

    def _nmap_service_scan(self, ip: str, ports_str: str) -> list:
        out, err, rc = run_cmd_streaming(
            ["nmap", "-sV", "-p", ports_str, "--open", "-oG", "-", ip],
            timeout=180
        )
        return self._parse_nmap(out)

    def _parse_nmap(self, output: str) -> list:
        results = []
        for line in output.splitlines():
            if "Ports:" in line and "/open/" in line:
                # Extract port list after "Ports: " prefix
                port_section = line.split("Ports: ", 1)
                if len(port_section) < 2:
                    continue
                # Each port entry is comma+space separated
                for entry in port_section[1].split(", "):
                    entry = entry.strip()
                    if "/open/" not in entry:
                        continue
                    seg = entry.split("/")
                    try:
                        port = int(seg[0])
                    except (ValueError, IndexError):
                        continue
                    proto = seg[1] if len(seg) > 1 else "tcp"
                    svc = seg[4] if len(seg) > 4 else "unknown"
                    results.append((port, svc, proto))
        return results

    def _socket_scan(self, ip: str) -> list:
        import socket
        results = []
        for port in SENSITIVE_SERVICE_PROBES:
            s = None
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(1)
                if s.connect_ex((ip, port)) == 0:
                    results.append((port, SENSITIVE_SERVICE_PROBES[port], "tcp"))
            except Exception:
                pass
            finally:
                if s:
                    try:
                        s.close()
                    except Exception:
                        pass
        return results

    def _save_port(self, ip: str, port: int, svc: str, proto: str):
        asset_val = f"{ip}:{port}"
        self.save("port", asset_val, {"service": svc, "protocol": proto, "ip": ip, "port": port})
        if svc and svc != "unknown":
            self.save("service", asset_val, {"service": svc, "protocol": proto})

    def _probe_sensitive_service(self, ip: str, port: int, service: str, proto: str):
        """针对敏感服务做未授权探测，标记攻击价值"""
        log(f"  [PROBE] {ip}:{port} ({service})")
        key = f"{ip}:{port}"

        # Redis 未授权
        if service == "Redis" and port == 6379:
            import socket
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(3)
                s.connect((ip, port))
                s.send(b"PING\r\n")
                data = s.recv(1024)
                s.close()
                if b"PONG" in data:
                    self.save("vulnerable", key, {
                        "type": "redis_unauth",
                        "severity": "critical",
                        "description": "Redis 未授权访问 - 可直接写入 SSH key 或 crontab 反弹 shell"
                    })
            except Exception:
                pass

        # Docker API 未授权
        if service == "Docker API":
            try:
                resp = self.http_get(f"http://{ip}:{port}/containers/json", timeout=5)
                if resp and resp.status_code == 200:
                    self.save("vulnerable", key, {
                        "type": "docker_unauth",
                        "severity": "critical",
                        "description": "Docker API 未授权 - 可创建特权容器逃逸宿主机"
                    })
            except Exception:
                pass

        # Elasticsearch 未授权
        if service == "Elasticsearch":
            try:
                resp = self.http_get(f"http://{ip}:{port}/_cat/indices", timeout=5)
                if resp and resp.status_code == 200 and ("yellow" in resp.text or "green" in resp.text):
                    self.save("vulnerable", key, {
                        "type": "es_unauth",
                        "severity": "high",
                        "description": "Elasticsearch 未授权 - 可读取全部索引数据"
                    })
            except Exception:
                pass

        # MongoDB 未授权
        if service == "MongoDB":
            self.save("vulnerable", key, {
                "type": "mongodb_unauth",
                "severity": "critical",
                "description": "MongoDB 可能未授权 - 建议手动验证: mongo {ip}:{port}"
            })

        # 标记为高价值服务
        self.save("sensitive", key, {
            "service": service,
            "port": port,
            "ip": ip,
            "risk": "high" if service in ["Redis", "MongoDB", "Docker API", "K8s API", "Vault",
                                           "WebLogic", "Jenkins", "Rsync"] else "medium"
        })


if __name__ == "__main__":
    PortScanCollector.main()
