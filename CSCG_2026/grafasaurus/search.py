import requests

base = "https://vjniqqo4ff2jk4wboajcx7f7pm-3000-grafasaurus.challenge.cscg.live"

# Thử các endpoint không cần auth
# endpoints = [
#     "/api/health",
#     "/api/frontend/settings",
#     "/api/admin/settings",
#     "/api/plugins",
#     "/api/datasources",
#     "/api/user",
#     "/api/org",
#     "/api/ds/query",
#     "/api/snapshots",
#     "/api/dashboards/home",
# ]

# for ep in endpoints:
#     r = requests.get(base + ep)
#     print(f"{r.status_code} {ep}: {r.text[:100]}")
    
# payload = {
#     "queries": [{
#         "refId": "A",
#         "datasource": {"type": "grafana", "uid": "-- Grafana --"},
#         "queryType": "list",
#         "path": "/",
#     }],
#     "from": "now-1h",
#     "to": "now"
# }
# r = requests.post(base + "/api/ds/query", json=payload)
# print(r.text[:500])