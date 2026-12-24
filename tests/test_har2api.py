import sys; sys.path.insert(0, "..")
import har2api as h
def test_template(): assert h.template_path("/api/menus/12/x") == "/api/menus/{id}/x"
def test_wall_small_html(): assert h.classify(200, "<title>Please wait</title>") == "BLOCKED:bot-wall"
def test_marker_in_json_not_wall():
    assert h.classify(200, '{"msg":"please wait"}' + "x"*30000) == "open"
def test_401(): assert h.classify(401, "{}") == "BLOCKED:http401"
def test_secret_gate(): assert "cookie" in h.secret_gate("Cookie: abc")
def test_schema(): assert h.schema_of({"a":[1]}) == {"a":["int"]}

def test_find_totals():
    assert h.find_totals({"data": {"total": 42, "last_page": 5}}) == {"total": 42, "last_page": 5}
def test_openapi():
    clusters = [{"method": "GET", "host": "x.example", "path": "/api/guide/list",
                 "query_keys": ["page", "per_page"], "schema": {"data": [{"title": "str"}]},
                 "verified": True, "pagination": {"paginated": True, "style": "page"}}]
    spec = h.to_openapi(clusters, "CSGE")
    assert spec["openapi"] == "3.1.0" and "/api/guide/list" in spec["paths"]
    assert spec["paths"]["/api/guide/list"]["get"]["x-pagination"]["style"] == "page"
