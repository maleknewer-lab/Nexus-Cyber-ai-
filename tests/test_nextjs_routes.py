"""Next.js entry points and how the authz module judges them, on a small project."""

import pytest

from core.scope import Scope
from modules.authz import AuthzModule
from modules.routes import read_routes, unread_frameworks

APP = {
    "package.json": '{"dependencies": {"next": "16.0.0"}}',
    "tsconfig.json": '{"compilerOptions": {"paths": {"@/*": ["./src/*"], "#lib/*": ["./src/lib/*"]}}}',
    "src/lib/auth.ts": """
import NextAuth from 'next-auth';
export const { auth, handlers } = NextAuth({ providers: [] });
""",
    "src/lib/index.ts": "export * from './guards';\nexport { track as log } from './log';",
    "src/lib/log.ts": "export function track() {}",
    "src/lib/guards.ts": """
import { auth } from '@/lib/auth';
export async function requireUser() {
  const session = await auth();
  if (!session?.user) throw new Error('Unauthorized');
  return session.user;
}
export async function requireAdmin() {
  const user = await requireUser();
  if (user.role !== 'admin') throw new Error('Forbidden');
  return user;
}
export async function getUser() { return (await auth())?.user; }
""",
    "src/app/api/auth/[...nextauth]/route.ts": "import { handlers } from '@/lib/auth';\nexport const { GET, POST } = handlers;",
    # Login only: any user reads any booking.
    "src/app/api/bookings/[id]/route.ts": """
import { auth } from '@/lib/auth';
export async function GET(req: Request, { params }: { params: Promise<{ id: string }> }) {
  const session = await auth();
  if (!session?.user) return Response.json({ error: 'x' }, { status: 401 });
  const { id } = await params;
  return Response.json(await prisma.booking.findUnique({ where: { id } }));
}
export async function DELETE(req: Request, { params }) {
  const session = await auth();
  if (!session) return new Response(null, { status: 401 });
  const { id } = await params;
  await prisma.booking.delete({ where: { id, userId: session.user.id } });
  return new Response(null, { status: 204 });
}
""",
    "src/app/api/bookings/route.ts": """
import { requireUser } from '#lib/index';
export const POST = async (req: Request) => {
  const user = await requireUser();
  const { spotId, totalPrice } = await req.json();
  return Response.json(await prisma.booking.create({ data: { spotId, totalPrice, userId: user.id } }));
};
""",
    "src/app/(admin)/api/admin/users/route.ts": """
import { requireUser, requireAdmin } from '@/lib';
export async function GET() { await requireUser(); return Response.json(await prisma.user.findMany()); }
export async function DELETE(req: Request) { await requireAdmin(); return remove(await req.json()); }
""",
    # Asks who it is, but does nothing with the answer.
    "src/app/api/export/route.ts": """
import { getUser } from '@/lib';
export async function POST() { const user = await getUser(); return Response.json(await dump()); }
""",
    "src/app/api/_drafts/route.ts": "export async function DELETE() { await wipe(); }",
    "src/app/api/news/route.ts": "export async function GET() { return Response.json(await news()); }",
    "src/app/api/webhooks/stripe/route.ts": """
export async function POST(req: Request) {
  const event = stripe.webhooks.constructEvent(await req.text(), req.headers.get('stripe-signature'), KEY);
  return Response.json({ ok: true });
}
""",
    "src/app/api/trpc/[trpc]/route.ts": "const handler = (req: Request) => fetchRequestHandler({ req });\nexport { handler as GET, handler as POST };",
    "src/pages/api/legacy/[id].ts": """
import { withAuth } from '@/lib/wrap';
async function handler(req, res) {
  if (req.method === 'GET') return res.json(await db.find(req.query.id));
  if (req.method === 'DELETE') { await db.remove(req.query.id); return res.end(); }
}
export default handler;
""",
    "src/pages/api/partners/index.ts": "export default async (req, res) => { await Partner.create(req.body); res.end(); };",
    "src/pages/api/wrapped.ts": """
import { withAuth } from 'some-package';
const handler = async (req, res) => { await db.user.update({ data: req.body }); };
export default withAuth(handler);
""",
    "src/app/actions.ts": """
'use server';
import { auth } from '@/lib/auth';
import { getUser } from '@/lib';
import { schema } from './schema';
export async function cancelBooking(bookingId: string) {
  await prisma.booking.update({ where: { id: bookingId }, data: { cancelled: true } });
}
export async function confirmBooking(bookingId: string) {
  const session = await auth();
  if (!session) return { error: 'login' };
  await finish(bookingId);
}
export async function updateProfile(input: ProfileInput) {
  const user = await getUser();
  if (!user) redirect('/login');
  await prisma.user.update({ where: { id: user.id }, data: input });
}
export async function updateProfileSafely(input: ProfileInput) {
  const user = await getUser();
  if (!user) redirect('/login');
  const data = schema.parse(input);
  await prisma.user.update({ where: { id: user.id }, data });
}
export const signIn = async (form: FormData) => { await login(form.get('email')); };
export async function getNews() { return news(); }
""",
    # The page checks the login, the action inside it does not.
    "src/app/admin/page.tsx": """
import { requireAdmin } from '@/lib';
export default async function Page() {
  await requireAdmin();
  async function purge(formData: FormData) {
    'use server';
    await prisma.log.deleteMany();
  }
  return <form action={purge}><p>Don't press</p><button>Purge</button></form>;
}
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


def run(path):
    scope = Scope.from_dict({"authorized": True, "targets": [
        {"name": "shop", "type": "web", "code_path": str(path), "urls": ["http://localhost:3000"]}]})
    return AuthzModule().run(scope.authorize("shop"), scope)


def severities(findings):
    out = {}
    for f in findings:
        if "route" in f.evidence:
            out.setdefault(f.evidence["route"], {})[f.evidence["check_id"]] = f.severity.value
    return out


def test_entry_points(project):
    found = read_routes(project(APP))
    assert {r.name for r in found.routes} == {
        "GET /api/auth/:nextauth*", "POST /api/auth/:nextauth*",
        "GET /api/bookings/:id", "DELETE /api/bookings/:id", "POST /api/bookings",
        "GET /api/admin/users", "DELETE /api/admin/users", "POST /api/export", "GET /api/news",
        "POST /api/webhooks/stripe", "GET /api/trpc/:trpc", "POST /api/trpc/:trpc",
        "GET /api/legacy/:id", "DELETE /api/legacy/:id", "ALL /api/partners", "ALL /api/wrapped",
        "ACTION cancelBooking", "ACTION confirmBooking", "ACTION updateProfile", "ACTION updateProfileSafely",
        "ACTION signIn", "ACTION getNews", "ACTION purge"}
    assert any("trpc" in gap for gap in found.gaps)


def test_suspicions_and_tests(project):
    assert severities(run(project(APP))) == {
        "GET /api/bookings/:id": {"authz-idor": "medium"},
        "DELETE /api/bookings/:id": {"authz-idor-test": "info"},
        "POST /api/bookings": {"authz-price": "medium", "authz-idor-test": "info"},
        "GET /api/admin/users": {"authz-privilege": "medium"},
        "DELETE /api/admin/users": {"authz-privilege-test": "info"},
        "POST /api/export": {"authz-missing-auth": "medium"},
        "POST /api/webhooks/stripe": {"authz-webhook-test": "info"},
        "DELETE /api/legacy/:id": {"authz-missing-auth": "medium"},
        "ALL /api/partners": {"authz-missing-auth": "medium"},
        "ACTION cancelBooking": {"authz-missing-auth": "medium", "authz-workflow-test": "info"},
        "ACTION confirmBooking": {"authz-idor": "medium", "authz-workflow": "low"},
        "ACTION updateProfile": {"authz-role-field": "medium"},
        "ACTION purge": {"authz-missing-auth": "high"},
    }


def test_action_is_explained_without_a_made_up_request(project):
    f = next(f for f in run(project(APP)) if f.evidence.get("route") == "ACTION cancelBooking"
             and f.evidence["check_id"] == "authz-workflow-test")
    assert "curl -i" not in f.evidence["test_plan"]["request"] and "cancelBooking" in f.evidence["test_plan"]["request"]
    assert "server action" in f.description
    assert "ACTION confirmBooking" in f.evidence["test_plan"]["related"]


GATE = """
import { NextResponse } from 'next/server';
export function %s(request) {
  %s
  const token = request.cookies.get('token');
  if (!token) return NextResponse.redirect(new URL('/login', request.url));
}
export const config = { matcher: %s };
"""


@pytest.mark.parametrize("name, condition, matcher, expected", [
    ("middleware", "", "['/api/:path*']", None),
    ("proxy", "", "'/((?!_next/static|favicon.ico).*)'", None),
    ("proxy", "", "['/dashboard/:path*', '/api/partners/:id(\\\\d+)']", "medium"),
    ("proxy", "", "'/((?!api).*)'", "medium"),
    # It decides by path: may or may not cover this route.
    ("middleware", "if (request.nextUrl.pathname === '/') return;", "['/api/:path*']", "low"),
])
def test_middleware_and_proxy(project, name, condition, matcher, expected):
    path = project({"package.json": APP["package.json"], f"{name}.ts": GATE % (name, condition, matcher),
                    "app/api/partners/route.ts": "export async function POST() { await add(); }"})
    found = severities(run(path)).get("POST /api/partners", {})
    assert found.get("authz-missing-auth") == expected


def test_monorepo_and_folders_named_like_build_output(project):
    path = project({"package.json": '{"workspaces": ["apps/*"]}',
                    "apps/web/package.json": APP["package.json"],
                    "apps/web/tsconfig.json": '{"compilerOptions": {"paths": {"@/*": ["./*"]}}}',
                    "apps/web/lib/guard.ts": "export function requireUser() { throw new Error('Unauthorized'); }",
                    "apps/web/app/api/build/route.ts":
                        "import { requireUser } from '@/lib/guard';\nexport async function POST() { requireUser(); }",
                    "apps/web/.next/server/app/api/x/route.js": "export function POST() {}"})
    route, = read_routes(path).routes
    assert route.name == "POST /api/build" and "Unauthorized" in route.middleware[0].body


@pytest.mark.parametrize("files, expected", [
    ({"wp-content/plugins/fly/fly.php": "<?php\n/**\n * Plugin Name: Fly\n */"}, ["WordPress"]),
    ({"composer.json": '{"require": {"laravel/framework": "^11"}}', "index.php": "<?php"}, ["Laravel"]),
    ({"index.php": "<?php echo 1;"}, ["PHP"]),
    ({"requirements.txt": "Django==5.1\nflask-cors\n"}, ["Django"]),
    ({"pyproject.toml": 'dependencies = [\n  "fastapi>=0.1",\n]'}, ["FastAPI"]),
    (APP, []),
])
def test_other_frameworks_are_named_as_gaps(project, files, expected):
    path = project(files)
    assert unread_frameworks(path) == expected
    if expected:
        gap, = run(path)
        assert expected[0] in gap.description and "diagnostic" in gap.tags


# ---- checks behind helpers -------------------------------------------------

HELPERS = {
    "package.json": APP["package.json"], "tsconfig.json": APP["tsconfig.json"],
    "src/lib/auth.ts": APP["src/lib/auth.ts"], "src/lib/guards.ts": APP["src/lib/guards.ts"],
    "src/lib/office.ts": "import { requireAdmin } from '@/lib/guards';\nexport function requireOffice() { return requireAdmin(); }",
    "src/lib/env.ts": "export function requireEnv(n: string) { if (!process.env[n]) throw new Error(n); return process.env[n]; }",
}


@pytest.mark.parametrize("code, expected", [
    # The check is in a function of the file, or behind two more.
    ("async function load(fd) { const me = await requireUser(); return { me }; }\n"
     "export async function cancelBooking(fd: FormData) { const { me } = await load(fd); await db.booking.delete({}); }", False),
    ("async function context(fd) { const me = await requireOffice(); return { me }; }\n"
     "export async function cancelBooking(fd: FormData) { await context(fd); await db.booking.delete({}); }", False),
    # The action hands its work to a function that checks.
    ("async function keep(run) { try { await run(); } catch (e) { throw e; } }\n"
     "async function work(fd) { await requireUser(); await db.booking.delete({}); }\n"
     "export async function cancelBooking(fd: FormData) { return keep(() => work(fd)); }", False),
    # Asks who it is, and lets everyone through.
    ("async function load(fd) { const me = await getUser(); return { me }; }\n"
     "export async function cancelBooking(fd: FormData) { await load(fd); await db.booking.delete({}); }", True),
    # The check only runs sometimes, or its refusal is swallowed.
    ("async function load(fd) { if (fd.get('x')) await requireUser(); return 1; }\n"
     "export async function cancelBooking(fd: FormData) { await load(fd); await db.booking.delete({}); }", True),
    ("async function load(fd) { if (fd.get('x')) { await requireUser(); } return 1; }\n"
     "export async function cancelBooking(fd: FormData) { await load(fd); await db.booking.delete({}); }", True),
    ("async function load(fd) { try { await requireUser(); } catch { } return 1; }\n"
     "export async function cancelBooking(fd: FormData) { await load(fd); await db.booking.delete({}); }", True),
    # Refuses for another reason than a missing login.
    ("async function load(fd) { const key = requireEnv('KEY'); if (!key) throw new Error('x'); return key; }\n"
     "export async function cancelBooking(fd: FormData) { await load(fd); await db.booking.delete({}); }", True),
])
def test_checks_behind_helpers(project, code, expected):
    head = ("'use server';\nimport { requireUser, getUser } from '@/lib/guards';\nimport { requireOffice } from '@/lib/office';\n"
            "import { requireEnv } from '@/lib/env';\n")
    found = severities(run(project({**HELPERS, "src/app/actions.ts": head + code})))
    assert ("authz-missing-auth" in found.get("ACTION cancelBooking", {})) is expected


def test_actions_that_need_no_login(project):
    found = severities(run(project({**HELPERS, "src/app/staff/actions.ts": """
'use server';
import { signOut } from '@/lib/auth';
export async function switchUser() { await signOut({ redirectTo: '/login' }); }
export async function setPasswordWithToken(fd: FormData) { await db.user.update({ where: { token: fd.get('token') } }); }
export async function lookupFlight(number: string) { return api(number); }
export async function closeAccount(id: string) { await db.user.delete({ where: { id } }); await signOut(); }
export async function setPassword(id: string, password: string) { await db.user.update({ where: { id }, data: { password } }); }
"""})))
    assert {name for name, checks in found.items() if "authz-missing-auth" in checks} == {
        "ACTION lookupFlight", "ACTION closeAccount", "ACTION setPassword"}  # in a staff file, reading needs a login too


@pytest.mark.parametrize("literal, expected", [("{ ...f, active }", False), ("{ ...input, active }", True),
                                               ("{\n    active,\n    ...input,\n  }", True)])
def test_object_built_from_checked_fields(project, literal, expected):
    found = severities(run(project({**HELPERS, "src/app/actions.ts": f"""
'use server';
import {{ requireUser }} from '@/lib/guards';
export async function updateAccount(input: Input) {{
  const me = await requireUser();
  const f = parseFields(input);
  const active = input.active === 'on';
  const next = {literal};
  await db.user.update({{ where: {{ id: me.id }}, data: next }});
  const changes = difference(next);
  await log({{ ...changes }});
}}
"""})))
    assert ("authz-role-field" in found.get("ACTION updateAccount", {})) is expected
