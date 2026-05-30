"""
㉑ API 深度探针 — GraphQL 内省 + API 版本/路径探测
如果发现 /graphql 端点 → 自动执行内省查询获取全部 Query/Mutation Schema
对已知 URL 拼接 API 路径字典探测未公开的接口
"""
import json
import re
from urllib.parse import urljoin, urlparse
from collectors.base import BaseCollector

# GraphQL 内省查询（获取完整 Schema）
GRAPHQL_INTROSPECTION_QUERY = """
query IntrospectionQuery {
  __schema {
    queryType { name }
    mutationType { name }
    subscriptionType { name }
    types {
      name
      kind
      description
      fields {
        name
        description
        args { name description type { name kind } }
        type { name kind }
      }
    }
  }
}
""".strip()

# API 路径探测字典（精简高频版本，避免重复 dir_scan）
API_PATH_GUESSES = [
    "/api",
    "/api/v1", "/api/v2", "/api/v3", "/api/v4",
    "/api/v1/swagger.json", "/api/v2/swagger.json",
    "/api/docs", "/api/doc", "/api/doc.html",
    "/api/swagger.json", "/api/openapi.json",
    "/api/v3/api-docs",
    "/v1/api-docs", "/v2/api-docs", "/v3/api-docs",
    "/swagger.json", "/swagger/v1/swagger.json",
    "/openapi.json", "/openapi.yaml",
    "/api-docs", "/api-docs.json",
    "/docs/api", "/documentation/api",
    "/api/internal", "/api/private", "/api/admin",
    "/api/health", "/api/ping", "/api/status",
    "/api/users", "/api/auth", "/api/login",
    "/api/graphql",
    "/graphql",
    "/graphiql",
    "/playground",
    "/.well-known/openid-configuration",
    "/actuator", "/actuator/health", "/actuator/info",
    "/actuator/mappings", "/actuator/env",
]


class ApiProbeCollector(BaseCollector):
    """GraphQL 内省 + API 版本探测"""

    def run_impl(self) -> str:
        urls = self.db.get_asset_values("url")
        domains = self.db.get_asset_values("domain")
        if not domains:
            domains = self.db.get_asset_values("subdomain")
        js_endpoints = self.db.get_asset_values("api_endpoint")

        targets: set[str] = set()

        # 从已知 URL 提取基础 URL
        for u in (urls or [])[:200]:
            try:
                p = urlparse(u)
                base = f"{p.scheme}://{p.hostname}"
                if p.port:
                    base += f":{p.port}"
                targets.add(base)
            except Exception:
                pass

        # 补充纯域名
        for d in (domains or [])[:30]:
            targets.add(f"https://{d}")
            targets.add(f"http://{d}")

        new_assets = 0
        graphql_found = 0
        api_hits = 0

        for base in list(targets)[:30]:
            domain = urlparse(base).hostname or ""
            if self.is_domain_dead(domain):
                continue

            # 1. GraphQL 探测
            for gql_path in ["/graphql", "/api/graphql", "/graphql/v1", "/v1/graphql",
                              "/query", "/api/query", "/gql"]:
                if self.is_domain_dead(domain):
                    break
                gql_url = urljoin(base, gql_path)
                result = self._probe_graphql(gql_url)
                if result:
                    graphql_found += 1
                    self.save("graphql", gql_url, result)
                    new_assets += 1
                    break  # 每个 base 只取一个 GraphQL

            # 2. API 路径探测
            for api_path in API_PATH_GUESSES:
                if self.is_domain_dead(domain):
                    break
                api_url = urljoin(base, api_path)
                try:
                    resp = self.http_get(api_url, timeout=8)
                    if not resp:
                        continue
                    status = resp.status_code
                    if status == 200:
                        content_type = resp.headers.get("Content-Type", "")
                        body = resp.text[:5000] if resp.text else ""

                        # 识别 API 响应特征
                        is_api = False
                        if "application/json" in content_type:
                            try:
                                json.loads(body)
                                is_api = True
                            except json.JSONDecodeError:
                                pass
                        elif any(k in body[:200] for k in ["swagger", "openapi", "paths", "definitions", "components"]):
                            is_api = True
                        elif "graphql" in body[:200].lower() and "query" in body[:200].lower():
                            is_api = True

                        if is_api:
                            api_hits += 1
                            self.save("api_endpoint", api_url, {
                                "status": status,
                                "content_type": content_type,
                                "body_preview": body[:500],
                            })
                            new_assets += 1
                except Exception:
                    pass

            # 3. JS 中提取的 API 端点进行验证
            for ep in (js_endpoints or [])[:50]:
                if not ep.startswith("http"):
                    ep = urljoin(base, ep)
                try:
                    resp = self.http_get(ep, timeout=8)
                    if resp and resp.status_code in (200, 401, 403):
                        self.save("api_endpoint", ep, {
                            "status": resp.status_code,
                            "source": "js_verified",
                        })
                        new_assets += 1
                except Exception:
                    pass

        return (f"GraphQL:{graphql_found} "
                f"API路径:{api_hits} "
                f"新增 {new_assets}")

    def _probe_graphql(self, url: str) -> dict | None:
        """探测 GraphQL 端点并尝试内省"""
        try:
            resp = self.http_get(url, timeout=8, params={"query": "{__typename}"})
            if not resp or resp.status_code != 200:
                return None

            text = resp.text
            if "data" not in text or "__typename" not in text:
                return None

            # 尝试内省
            intro_resp = self.http_get(url, timeout=15, params={"query": GRAPHQL_INTROSPECTION_QUERY})
            if not intro_resp or intro_resp.status_code != 200:
                return {"introspection": False, "note": "GraphQL 端点存在但内省被禁用"}

            try:
                schema = intro_resp.json()
                data = schema.get("data", {})
                if not data:
                    return {"introspection": False, "note": "内省返回空数据"}

                s = data.get("__schema", {})
                query_type = s.get("queryType", {}).get("name", "")
                mutation_type = s.get("mutationType", {}).get("name", "")
                types = s.get("types", [])

                # 提取所有 Query 和 Mutation（不含系统类型）
                system_types = {"__Schema", "__Type", "__Field", "__InputValue", "__EnumValue",
                                "__Directive", "String", "Int", "Float", "Boolean", "ID"}
                operations = []
                for t in types:
                    if t.get("kind") == "OBJECT" and t["name"] not in system_types:
                        fields = t.get("fields") or []
                        op_names = [f["name"] for f in fields[:100] if f.get("name")]
                        if op_names:
                            operations.append({
                                "type_name": t["name"],
                                "description": (t.get("description") or "")[:200],
                                "fields": op_names[:50],
                            })

                return {
                    "introspection": True,
                    "query_type": query_type,
                    "mutation_type": mutation_type,
                    "operation_types": len(operations),
                    "total_operations": sum(len(o["fields"]) for o in operations),
                    "operations_sample": operations[:10],
                }
            except (json.JSONDecodeError, KeyError):
                return {"introspection": False, "note": "内省结果解析失败"}

        except Exception:
            return None


if __name__ == "__main__":
    ApiProbeCollector.main()
