"""StaticRouteBridge (bridge A) tests: Express route registration -> file->endpoint map."""

from app.core.bridges.express_static import StaticRouteBridge, parse_express_routes

SAMPLE = """
import dataErasure from './routes/dataErasure'
const login = require('./routes/login')
const search = require('./routes/search')
const { getProductReviews, createProductReviews } = require('./routes/productReviews')
import { verify } from './lib/insecurity'

function start () {
  app.post('/rest/user/login', login())
  app.get('/rest/products/search', search())
  app.get('/rest/products/:id/reviews', getProductReviews())
  app.put('/rest/products/:id/reviews', createProductReviews())
  app.get(['/.well-known/security.txt', '/security.txt'], verify.accessControlChallenges())
  app.use('/api/Quantitys', security.isAccounting())
}
"""


def test_maps_route_file_to_normalised_endpoint():
    routes = parse_express_routes(SAMPLE)
    assert routes["routes/login.ts"] == ["POST /rest/user/login"]
    assert routes["routes/search.ts"] == ["GET /rest/products/search"]


def test_destructured_require_maps_each_symbol():
    routes = parse_express_routes(SAMPLE)
    assert routes["routes/productReviews.ts"] == [
        "GET /rest/products/:id/reviews",
        "PUT /rest/products/:id/reviews",
    ]


def test_non_route_symbols_and_unregistered_files_do_not_map():
    routes = parse_express_routes(SAMPLE)
    # `verify` comes from ./lib, not ./routes -> the security.txt route maps to no file
    assert not any("security.txt" in ep for eps in routes.values() for ep in eps)
    # a source file never registered (e.g. a codefix snippet) has no endpoints
    assert routes.get("data/static/codefixes/loginAdminChallenge_1.ts") is None


def test_bridge_reads_server_file_and_scopes_lookup(tmp_path):
    (tmp_path / "server.ts").write_text(SAMPLE, encoding="utf-8")
    bridge = StaticRouteBridge(tmp_path)
    assert bridge.endpoints_for("routes/login.ts") == ["POST /rest/user/login"]
    assert bridge.endpoints_for("routes/search.ts") == ["GET /rest/products/search"]
    assert bridge.endpoints_for("data/static/codefixes/x.ts") == []  # maps to nothing


def test_bridge_with_no_server_file_maps_nothing(tmp_path):
    assert StaticRouteBridge(tmp_path).endpoints_for("routes/login.ts") == []
