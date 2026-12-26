"""The finance module on small projects: what moves money and which safeguards it sees."""

import socket

import pytest

import knowledge_base
from core.finding import OwaspCategory, Severity
from core.fingerprint import fingerprint
from core.history import ScanRecord
from core.scope import Scope, ScopeError
from core.orchestrator import Orchestrator
from modules import finance
from modules.finance import CHECKS, FinanceModule
from modules.money_js import read_money
from modules.routes.base import Snippet
from poc import annotate_results
from reporting import html_report
from reporting.scan_view import ScanView

NEXT = {
    "package.json": '{"dependencies": {"next": "15.0.0"}}',
    "lib/session.ts": """
export async function requireUser() {
  const session = await auth();
  if (!session) throw new Error('Unauthorized');
  return session.user;
}
""",
    "lib/wallet.ts": """
import { prisma } from './prisma';
export async function transfer(from: string, to: string, amount: number) {
  const source = await prisma.wallet.findUnique({ where: { id: from } });
  if (source.balance < amount) throw new Error('Not today');
  await prisma.wallet.update({ where: { id: from }, data: { balance: source.balance - amount } });
  await credit(to, amount);
}
async function credit(to: string, amount: number) {
  await prisma.wallet.update({ where: { id: to }, data: { balance: { increment: amount } } });
}
export async function safeTransfer(userId: string, to: string, amount: number, key: string) {
  return prisma.$transaction(async (tx) => {
    const done = await tx.walletTransaction.findUnique({ where: { idempotencyKey: key } });
    if (done) return done;
    const debit = await tx.wallet.updateMany({
      where: { userId, balance: { gte: amount } }, data: { balance: { decrement: amount } } });
    if (debit.count !== 1) throw new Error('INSUFFICIENT_FUNDS');
    await tx.wallet.update({ where: { id: to }, data: { balance: { increment: amount } } });
    return tx.walletTransaction.create({ data: { userId, to, amount, idempotencyKey: key } });
  });
}
""",
    "lib/prisma.ts": "export const prisma = new PrismaClient();",
    "app/api/transfer/route.ts": """
import { transfer } from '@/lib/wallet';
import { requireUser } from '@/lib/session';
export async function POST(req: Request) {
  await requireUser();
  const { fromAccountId, toAccountId, amount } = await req.json();
  return Response.json(await transfer(fromAccountId, toAccountId, amount));
}
""",
    "app/api/v2/transfer/route.ts": """
import { safeTransfer } from '@/lib/wallet';
import { requireUser } from '@/lib/session';
const Body = z.object({ to: z.string(), amount: z.number().int().positive().max(100_000), key: z.string().uuid() });
export async function POST(req: Request) {
  const user = await requireUser();
  const { to, amount, key } = Body.parse(await req.json());
  return Response.json(await safeTransfer(user.id, to, amount, key));
}
""",
    "app/api/webhooks/stripe/route.ts": """
export async function POST(req: Request) {
  const { data } = stripe.webhooks.constructEvent(await req.text(), signature, secret);
  await prisma.wallet.update({ where: { userId: data.userId }, data: { balance: { increment: data.amount } } });
}
""",
    "app/actions.ts": """'use server';
export async function refundPayment(paymentId: string, amount: number) {
  const payment = await db.payment.findUnique({ where: { id: paymentId } });
  await stripe.refunds.create({ payment_intent: payment.intent, amount });
}
""",
    # Not about money: a shuttle service, a trip, a customer record.
    "app/api/transfers/route.ts": """
export async function POST(req: Request) {
  const { flight, from, to } = await req.json();
  await prisma.shuttle.create({ data: { flight, from, to } });
}
""",
    "app/api/customers/route.ts":
        "export async function POST(req) { await stripe.customers.create({ email: (await req.json()).email }); }",
    "app/api/wallet/route.ts": "export async function GET() { return Response.json(await prisma.wallet.findMany()); }",
}

EXPRESS = {
    "app.js": """
const app = express();
const wallet = require('./services/wallet');
app.post('/wallets/:walletId/withdraw', requireLogin, async (req, res) => {
  const value = Number(req.body.amount);
  if (!(value > 0)) return res.status(400).end();
  await wallet.withdraw(req.params.walletId, value);
  res.json({ ok: true });
});
app.post('/deposit', requireLogin, async (req, res) => {
  const user = await User.findById(req.user.id);
  user.balance += req.body.amount;
  await user.save();
  res.json({ balance: user.balance });
});
app.post('/spend', requireLogin, async (req, res) => {
  const { amount } = req.body;
  await User.updateOne({ _id: req.user.id }, { $inc: { balance: -amount } });
  res.end();
});
app.post('/pay', requireLogin, payments.pay);
app.post('/cart', requireLogin, async (req, res) => {
  const { productId, quantity } = req.body;
  res.json(await Cart.create({ productId, quantity }));
});
""",
    "services/wallet.js": """
class WalletService {
  async withdraw(id, amount) {
    const client = await pool.connect();
    await client.query('BEGIN');
    const { rows } = await client.query('SELECT balance FROM wallets WHERE id = $1 FOR UPDATE', [id]);
    if (rows[0].balance < amount) throw new Error('no');
    await client.query('UPDATE wallets SET balance = balance - $1 WHERE id = $2', [amount, id]);
    await client.query('INSERT INTO wallet_transactions (wallet_id, amount) VALUES ($1, $2)', [id, -amount]);
    await client.query('COMMIT');
  }
}
module.exports = new WalletService();
""",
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


def scope_for(path, **target):
    return Scope.from_dict({"authorized": True, "targets": [
        {"name": "bank", "type": "web", "code_path": str(path) if path else None, **target}]})


def run(path, **target):
    scope = scope_for(path, **target)
    return FinanceModule().run(scope.authorize("bank"), scope)


def by_route(findings):
    out = {}
    for f in findings:
        if "route" in f.evidence:
            out.setdefault(f.evidence["route"], {})[f.evidence["check_id"]] = f
    return out


def severities(findings):
    return {route: {check.removeprefix("finance-"): f.severity.value for check, f in checks.items()}
            for route, checks in by_route(findings).items()}


# ---- routes ---------------------------------------------------------------------

def test_nextjs_routes(project):
    assert severities(run(project(NEXT))) == {
        "POST /api/transfer": {"amount": "high", "race": "high", "atomicity": "high", "idempotency": "medium",
                               "owner": "high", "ledger": "low"},
        # Every safeguard is there: only tests are left.
        "POST /api/v2/transfer": {"amount-test": "info", "race-test": "info", "idempotency-test": "info"},
        "POST /api/webhooks/stripe": {"race-test": "info", "idempotency": "medium", "ledger": "low"},
        "ACTION refundPayment": {"amount": "medium", "limit": "medium", "idempotency": "medium", "owner": "high"},
    }


def test_express_routes(project):
    assert severities(run(project(EXPRESS))) == {
        "POST /wallets/:walletId/withdraw": {"amount-test": "info", "race-test": "info", "idempotency": "medium",
                                             "owner": "high"},
        "POST /deposit": {"amount": "high", "limit": "low", "race": "high", "idempotency": "medium", "ledger": "low"},
        "POST /spend": {"amount": "high", "limit": "low", "overdraft": "high", "race-test": "info",
                        "idempotency": "medium", "ledger": "low"},
        # The handler was not found, so nothing is claimed about it.
        "POST /pay": {"amount-test": "info", "idempotency-test": "info"},
    }


def test_findings_point_at_the_code_and_carry_a_test_plan(project):
    findings = by_route(run(project(NEXT), urls=["http://localhost:3000"]))["POST /api/transfer"]
    race = findings["finance-race"]
    assert race.evidence["seen_in"] == "lib/wallet.ts:6"
    assert "source.balance - amount" in race.evidence["code"]
    assert race.owasp_category == OwaspCategory.A04_INSECURE_DESIGN and "CWE-362" in race.tags
    assert findings["finance-owner"].owasp_category == OwaspCategory.A01_BROKEN_ACCESS_CONTROL
    request = findings["finance-amount"].evidence["test_plan"]["request"]
    assert "http://localhost:3000/api/transfer" in request and "'{\"amount\": -100}'" in request.replace("\\", "")
    for f in findings.values():
        plan = f.evidence["test_plan"]
        assert plan["setup"] and plan["steps"] and plan["safe"] and plan["vulnerable"]


def test_example_request_uses_the_field_of_the_route(project):
    code = NEXT["app/actions.ts"].replace("amount", "refundAmount")
    found = by_route(run(project({**NEXT, "app/actions.ts": code})))["ACTION refundPayment"]
    assert '{"refundAmount": -100}' in found["finance-amount"].evidence["test_plan"]["request"]


def test_map_lists_money_routes_with_their_safeguards(project):
    overview = next(f for f in run(project(NEXT)) if f.evidence.get("check_id") == "finance-routes")
    lines = overview.evidence["routes"]
    assert len(lines) == 4
    assert "(transaction, conditional update, idempotency, ledger)" in next(x for x in lines if "/v2/" in x)


def test_fixing_the_race_changes_the_identity_of_the_finding(project):
    before = by_route(run(project(NEXT)))["POST /api/transfer"]["finance-race"]
    fixed = NEXT["lib/wallet.ts"].replace("findUnique({ where: { id: from } })",
                                          "findUnique({ where: { id: from }, lock: 'pessimistic' })")
    after = by_route(run(project({**NEXT, "lib/wallet.ts": fixed})))["POST /api/transfer"]
    assert fingerprint(after["finance-race-test"]) != fingerprint(before)


def test_admin_routes_may_name_any_account(project):
    code = EXPRESS["app.js"].replace("'/wallets/:walletId/withdraw', requireLogin", "'/wallets/:walletId/withdraw', requireRole('admin')")
    found = severities(run(project({**EXPRESS, "app.js": code})))
    assert "owner" not in found["POST /wallets/:walletId/withdraw"]


def test_unmounted_router_keeps_the_severity_of_what_the_code_shows(project):
    path = project({"r.js": """
const router = express.Router();
router.post('/spend', async (req, res) => { const u = await find(req.body.id); u.balance -= req.body.amount; await u.save(); });
module.exports = router;
"""})
    found = severities(run(path))["POST /spend"]
    assert found["race"] == "high" and found["amount"] == "low"


# ---- patterns ----------------------------------------------------------------------

def money(code, amounts=("amount",)):
    return read_money([Snippet("a.ts", 1, code)], "", set(amounts))


@pytest.mark.parametrize("code, lost, down", [
    ("user.balance -= amount; await user.save();", True, True),
    ("w.balance = w.balance + amount;", True, False),
    ("const newBalance = w.balance - amount;\nawait db.update(w).set({ balance: newBalance });", True, True),
    ("const balance = w.balance.minus(amount);\nawait repo.update(id, { balance });", True, True),
    ("const next = rows[0].balance - amount;\nawait c.query('UPDATE w SET balance = $1', [next]);", True, True),
    ("await tx.w.update({ data: { balance: { decrement: amount } } });", False, True),
    ("await W.increment('balance', { by: amount });", False, False),
    ("await W.updateOne({ _id }, { $inc: { 'balance': -amount } });", False, True),
    ("await db.update(w).set({ balance: sql`${w.balance} - ${amount}` });", False, True),
    ("await W.update({ balance: sequelize.literal('balance - 5') });", False, True),
    ("await sql`UPDATE w SET balance = balance - ${amount} WHERE id = ${id}`;", False, True),
])
def test_balance_updates(code, lost, down):
    found = money(code)
    assert bool(found.balance_write) and bool(found.lost_update) == lost and bool(found.debit) == down
    assert found.balance_writes == 1


@pytest.mark.parametrize("code", [
    "const left = w.balance - amount;\nres.json({ balance: left });",
    "res.json({ balance: w.balance - amount });",
    "loadBalancer.weight += 1; hash.update(amount);",
])
def test_what_is_no_balance_update(code):
    found = money(code)
    assert not found.moves and found.writes == 0


@pytest.mark.parametrize("code, floor", [
    ("if (amount <= 0) throw new Error();", True),
    ("if (!(Number(amount) > 0)) return;", True),
    ("const value = Number(amount);\nif (value < MIN_TRANSFER) return;", True),
    ("if (new Decimal(amount).lte(0)) return;", True),
    ("const s = z.object({ amount: z.coerce.number().positive() });", True),
    ("const s = Joi.object({ amount: Joi.number().min(1).required() });", True),
    ("body('amount').isFloat({ min: 0.01 })", True),
    ("const s = { amount: { type: 'number', exclusiveMinimum: 0 } };", True),
    ("if (!amount || isNaN(amount)) return;", False),
    ("if (amount > 5000) return;", False),
    ("if (amount > wallet.balance) return;", False),
    ("const s = z.object({ amount: z.number(), note: z.string().min(1) });", False),
])
def test_lower_bound(code, floor):
    assert money(code).has_floor == floor


@pytest.mark.parametrize("code, ceiling", [
    ("if (amount > 5000) return;", True),
    ("if (amount > MAX_TRANSFER) return;", True),
    ("if (amount > payment.amount - payment.refunded) return;", True),
    ("if (amount > payment.remaining) return;", True),
    ("const s = z.object({ amount: z.number().positive().max(100) });", True),
    ("if (amount > 0) go();", False),
])
def test_upper_bound(code, ceiling):
    assert money(code).has_ceiling == ceiling


def test_saving_inside_a_transaction_is_no_ledger():
    assert not money("await user.save({ transaction: t });").ledger
    assert money("await LedgerEntry.create({ amount });").ledger


# ---- in the framework ----------------------------------------------------------------

def test_nothing_is_sent(project, monkeypatch):
    def refuse(*args, **kwargs):
        raise AssertionError("network access")
    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    assert run(project(NEXT), urls=["https://bank.example"])


def test_targets_outside_the_scope_are_refused(project):
    with pytest.raises(ScopeError):
        Orchestrator(scope_for(project(NEXT)), [FinanceModule()]).run(["other"])


@pytest.mark.parametrize("files, title", [
    (None, "FINANCE skipped: no code_path"),
    ({"main.js": "Fastify().get('/x', f)"}, "FINANCE: no routes found"),
])
def test_gaps_are_reported(project, files, title):
    f, = run(project(files) if files else None)
    assert title in f.title and "diagnostic" in f.tags


def test_a_framework_without_a_money_reader_is_a_gap(project, monkeypatch):
    monkeypatch.setattr(finance, "READ_MONEY", {"Next.js": read_money})
    findings = run(project(EXPRESS))
    assert not by_route(findings)
    assert any("Express" in f.description and "diagnostic" in f.tags for f in findings)


def test_checks_are_complete_and_explained(project):
    findings = [f for checks in by_route(run(project({**NEXT, **EXPRESS}))).values() for f in checks.values()]
    assert {f.evidence["check_id"].removesuffix("-test") for f in findings} == set(CHECKS)
    for f in findings:
        assert knowledge_base.lookup(f).owasp is None, f.evidence["check_id"]
    assert all(f.severity != Severity.INFO or "manual-test" in f.tags for f in findings)


def test_shown_in_the_html_report(project):
    results = {"bank": run(project(NEXT))}
    annotate_results(results)
    record = ScanRecord(engagement="e", targets=["bank"], modules=["finance"], results=results)
    page = html_report.render(ScanView(record))
    assert CHECKS["finance-race"].steps[0] in page and "lib/wallet.ts:6" in page
    assert "خريطة المسارات المالية" in page and "POST /api/v2/transfer" in page


def test_a_money_word_in_the_path_is_not_enough(project):
    code = """
const app = require('express')();
app.post('/wallet/connect', (req, res) => {
  if (seen.has(req.body.address)) seen.delete(req.body.address);
  Game.update({ solved: true }, { where: { key: 'x' } });
  Log.create({ text: 'x' });
  res.end();
});
app.post('/wallet/close', (req, res) => {
  Wallet.update({ open: false }, { where: { id: 1 } });
  res.end();
});
"""
    found = by_route([f for f in run(project({"app.js": code})) if f.evidence.get("route")])
    assert set(found) == {"POST /wallet/close"}
