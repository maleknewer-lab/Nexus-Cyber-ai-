"""Route map and authorization test plan, on small Express projects written to disk."""

import pytest

from core.finding import OwaspCategory, Severity
from core.fingerprint import fingerprint
from core.history import ScanRecord
from core.scope import Scope
from modules.authz import CHECKS, AuthzModule
from modules.routes import read_routes
from modules.routes.js_source import mask
from reporting import html_report
from reporting.scan_view import ScanView

APP = {
    "server.js": """
const express = require('express');
const { requireLogin } = require('./middleware/auth');
const API = '/api';
const app = express();
app.use(express.json());
app.use(helmet.frameguard());
app.use(cookieParser('kekse'));
app.get('port');                       // a setting, not a route
app.post('/login', (req, res) => res.json(login(req.body)));
app.delete('/cache', clearCache);
app.use(`${API}/bookings`, requireLogin, require('./routes/bookings'));
app.use(API + '/admin', requireLogin, require('./routes/admin'));
require('./routes/legacy')(app);
axios.get('/api/other', { timeout: 1 });
""",
    "middleware/auth.js": """
exports.requireLogin = (req, res, next) => {
  const user = sessions.get(req.cookies.sid);
  if (!user) return res.status(401).end();   // it's "quoted" { here
  req.member = user;
  next();
};
exports.adminOnly = [exports.requireLogin, (req, res, next) =>
  req.member.role === 'admin' ? next() : res.sendStatus(403)];
""",
    "routes/bookings.js": """
const router = require('express').Router();
const ctrl = require('../controllers/bookings');
router.get('/:id', ctrl.show);
router.route('/:id/notes')
  .get(ctrl.notes)
  .post(validate(schema), ctrl.addNote);
router.post('/:id/confirm', wrap(ctrl.confirm));
router.post('/:id/cancel', ctrl.cancel);
router.post('/', ctrl.create);
module.exports = router;
""",
    "controllers/bookings.js": """
const service = require('../services/bookings');
exports.show = async (req, res) => {
  res.json(await Booking.findById(req.params.id));
};
exports.notes = async (req, res) => {
  res.json(await Note.find({ booking: req.params.id, owner: req.member.id }));
};
exports.addNote = async function (req, res) { res.json(await service.note(req.member, req.params.id)); };
exports.confirm = async (req, res) => { await service.confirm(req.params.id); res.json({ ok: true }); };
exports.cancel = async (req, res) => {
  const booking = await Booking.findOne({ _id: req.params.id, owner: req.member.id });
  if (booking.status !== 'open') return res.sendStatus(409);
  res.json(await booking.cancel());
};
exports.create = async (req, res) => {
  const { from, totalPrice } = req.body;
  res.json(await Booking.create({ from, totalPrice, owner: req.member.id }));
};
""",
    "routes/admin.ts": """
import { Router, Request, Response } from 'express';
import { requireRole } from '../middleware/roles';
const router: Router = Router();
router.get<Params>('/users', (req: Request, res: Response) => list(res));
router.use(requireRole('admin'));
router.delete('/users/:id', removeUser);
export default router;
""",
    "routes/legacy.js": """
module.exports = (app) => {
  app.put('/profile', requireLogin, async (req, res) => {
    await User.updateOne({ _id: req.user.id }, req.body);
  });
  app.post('/webhook/payments', (req, res) => { markPaid(req.body.order); res.end(); });
};
""",
    "routes/orphan.js": """
const router = express.Router();
router.delete('/files/:id', (req, res) => remove(req.params.id));
module.exports = router;
""",
    "node_modules/x/index.js": "const app = express(); app.delete('/hidden', f);",
    "test/app.test.js": "const app = express(); app.delete('/hidden', f);",
}


@pytest.fixture
def project(tmp_path):
    def write(files):
        for name, text in files.items():
            path = tmp_path / "app" / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
        return tmp_path / "app"
    return write


def run(path, **target):
    scope = Scope.from_dict({"authorized": True, "targets": [
        {"name": "shop", "type": "web", "code_path": str(path) if path else None, **target}]})
    return AuthzModule().run(scope.authorize("shop"), scope)


def by_route(findings):
    out = {}
    for f in findings:
        if "route" in f.evidence:
            out.setdefault(f.evidence["route"], {})[f.evidence["check_id"]] = f
    return out


# ---- reading the code ----------------------------------------------------

def test_mask_keeps_positions_and_hides_what_is_not_code():
    src = "a('x)'); // (\nb(`t${f({a: '}'})})`); /* ) */ c(/[)/]\\)/g, d / 2);"
    code, text = mask(src)
    assert len(code) == len(text) == len(src) and code.count("\n") == 1
    assert code.count("(") == code.count(")") == 3
    assert "'x)'" in text and "// (" not in text and "d / 2" in code


def test_routes_are_followed_across_files(project):
    routes = {f"{r.method} {r.path}": r for r in read_routes(project(APP)).routes}
    assert set(routes) == {
        "POST /login", "DELETE /cache",
        "GET /api/bookings/:id", "GET /api/bookings/:id/notes", "POST /api/bookings/:id/notes",
        "POST /api/bookings/:id/confirm", "POST /api/bookings/:id/cancel", "POST /api/bookings",
        "GET /api/admin/users", "DELETE /api/admin/users/:id",
        "PUT /profile", "POST /webhook/payments", "DELETE /files/:id"}
    notes = routes["POST /api/bookings/:id/notes"]
    assert (notes.file, notes.line) == ("routes/bookings.js", 7)
    assert [c.label for c in notes.middleware][-2:] == ["requireLogin", "validate()"]
    assert "service.note" in notes.handler.body
    assert not routes["DELETE /files/:id"].mounted and notes.mounted
    # router.use() counts for the routes after it only.
    assert "requireRole('admin')" in [c.label for c in routes["DELETE /api/admin/users/:id"].middleware]
    assert "requireRole('admin')" not in [c.label for c in routes["GET /api/admin/users"].middleware]


def test_split_registration_and_named_groups(project):
    path = project({"app.js": """
const app = express();
const guards = [requireLogin, requireRole('staff')];
app.use('/a/:id', requireLogin);
app.get('/a/:id', show);
app.get('/b', isLoggedIn);
app.get('/b', show);
app.get(['/c', '/d'], ...guards, show);
app.use('/a', requireLogin);
"""})
    routes = {r.path: [c.label for c in r.middleware] for r in read_routes(path).routes}
    assert routes == {"/a/:id": ["requireLogin"], "/b": ["isLoggedIn"],
                      "/c": ["requireLogin", "requireRole('staff')"], "/d": ["requireLogin", "requireRole('staff')"]}


# ---- judging the routes --------------------------------------------------

def test_suspicions_and_tests(project):
    found = by_route(run(project(APP)))
    severities = {route: {check: f.severity.value for check, f in checks.items()} for route, checks in found.items()}
    assert severities == {
        "DELETE /cache": {"authz-missing-auth": "medium"},
        "GET /api/bookings/:id": {"authz-idor": "medium"},
        "GET /api/bookings/:id/notes": {"authz-idor-test": "info"},
        "POST /api/bookings/:id/notes": {"authz-idor-test": "info"},
        "POST /api/bookings/:id/confirm": {"authz-idor": "medium", "authz-workflow": "low"},
        "POST /api/bookings/:id/cancel": {"authz-idor-test": "info", "authz-workflow-test": "info"},
        "POST /api/bookings": {"authz-price": "medium"},
        "GET /api/admin/users": {"authz-privilege": "medium"},
        "DELETE /api/admin/users/:id": {"authz-privilege-test": "info"},
        "PUT /profile": {"authz-role-field": "medium"},
        "POST /webhook/payments": {"authz-webhook": "medium"},
        # Medium by itself, but the place where it is mounted was not found.
        "DELETE /files/:id": {"authz-missing-auth": "low"},
    }


def test_findings_carry_a_usable_test_plan(project):
    findings = run(project(APP), urls=["http://localhost:3000/"])
    f = by_route(findings)["POST /api/bookings/:id/confirm"]["authz-workflow"]
    assert f.owasp_category == OwaspCategory.A04_INSECURE_DESIGN and "CWE-841" in f.tags
    assert f.location.replace("\\", "/").endswith("routes/bookings.js:8")
    plan = f.evidence["test_plan"]
    assert '-X POST "http://localhost:3000/api/bookings/ID_OF_USER_A/confirm"' in plan["request"]
    assert "POST /api/bookings/:id/cancel" in plan["related"]
    assert all(f.evidence["test_plan"]["steps"] for f in findings if "route" in f.evidence)
    # Arguments of middleware can hold secrets.
    assert "kekse" not in str([f.to_dict() for f in findings])
    inventory = next(f for f in findings if f.evidence["check_id"] == "authz-routes")
    assert len(inventory.evidence["routes"]) == 13


def test_anonymous_requests_carry_no_login(project):
    f = by_route(run(project(APP)))["DELETE /cache"]["authz-missing-auth"]
    assert "Authorization" not in f.evidence["test_plan"]["request"]


def test_admin_route_without_login_is_high(project):
    path = project({"app.js": "const app = express();\napp.get('/admin/stats', show);\napp.get('/news', news);"})
    findings = by_route(run(path))
    assert findings["GET /admin/stats"]["authz-missing-auth"].severity == Severity.HIGH
    assert "GET /news" not in findings


def test_fixing_a_route_changes_its_identity_but_moving_it_does_not(project):
    code = "const app = express();\napp.get('/orders/:id', requireLogin, (req, res) => find(req.params.id));"

    def only(text):
        f, = by_route(run(project({"app.js": text})))["GET /orders/:id"].values()
        return f

    before, moved = only(code), only("\n\n" + code)
    fixed = only(code.replace("params.id", "params.id, req.user.id"))
    assert fingerprint(before) == fingerprint(moved) and before.location != moved.location
    assert fingerprint(fixed) != fingerprint(before) and fixed.severity == Severity.INFO


@pytest.mark.parametrize("files, title", [
    (None, "no code_path"),
    ({"main.js": "Fastify().get('/x', f)"}, "no routes found"),
])
def test_gaps_are_reported(project, files, title):
    f, = run(project(files) if files else None)
    assert title in f.title and "diagnostic" in f.tags


def test_checks_are_complete():
    for key, check in CHECKS.items():
        assert key.startswith("authz-") and check.steps and check.safe and check.vulnerable


def test_plan_and_route_map_are_in_the_html_report(project):
    findings = run(project(APP))
    record = ScanRecord(engagement="e", targets=["shop"], modules=["authz"], results={"shop": findings})
    page = html_report.render(ScanView(record))
    assert CHECKS["authz-idor"].steps[1] in page and "ID_OF_USER_A/confirm" in page
    assert "GET /api/admin/users  [requireLogin]" in page
    assert "&#34;steps&#34;" not in page  # shown as a plan, not as raw data


def test_groups_of_checks_in_other_files_count(project):
    routes = {f["route"] for f in (x.evidence for x in run(project({
        "app.js": """
const app = require('express')();
const mw = require('./mw');
app.put('/users/:id', mw.member, users.edit);
app.put('/cards/:id', mw.basic, cards.edit);
app.put('/orders/:id', [json].concat([mw.requireLogin]), orders.edit);
app.put('/invoices/:id', [json].concat([mw.count]), invoices.edit);
""",
        "mw.js": """
const auth = require('./auth');
module.exports.requireLogin = (req, res, next) => req.user ? next() : res.sendStatus(401);
module.exports.count = (req, res, next) => { hits++; next(); };
module.exports.member = [module.exports.count, auth.session.authenticate];
module.exports.basic = [module.exports.count];
""",
        "auth.js": "module.exports = { get session () { return require('./session') } };\n",
    }))) if f.get("check_id") == "authz-missing-auth"}
    assert routes == {"PUT /cards/:id", "PUT /invoices/:id"}


def test_error_handlers_are_no_login_check(project):
    found = by_route(run(project({"app.js": """
const app = require('express')();
app.use((err, req, { statusCode }, next) => { if (statusCode === 401) log(err); next(err); });
app.get('/metrics', (req, res) => res.end(numbers()));
app.post('/feedback', (req, res) => res.json(save(req.body.text)));
"""})))
    assert "authz-missing-auth" in str(found["GET /metrics"])
    assert "authz-missing-auth" not in str(found.get("POST /feedback"))
