import { cookies } from 'next/headers';

export async function POST(request: Request) {
  const { email, url, file } = await request.json();
  // ruleid: nexus-sql-injection
  await sql.query(`SELECT * FROM users WHERE email = '${email}'`);
  // ok: nexus-sql-injection
  await sql.query('SELECT * FROM users WHERE email = $1', [email]);
  // ruleid: nexus-nosql-injection
  await users.findOne({ email });
  // ruleid: nexus-ssrf
  const res = await fetch(url);
  // ruleid: nexus-path-traversal
  return new Response(await fs.readFile(path.join(ROOT, file)));
}

export async function GET(request: NextRequest) {
  const target = request.nextUrl.searchParams.get('target');
  // ruleid: nexus-ssrf
  await fetch(`https://${target}/x`);
  const { searchParams } = new URL(request.url);
  // ruleid: nexus-command-injection
  exec('convert ' + searchParams.get('name'));
  // ok: nexus-command-injection
  exec('convert ' + settings.get('name'));
}

export async function PATCH(request: Request) {
  const body = await request.json();
  // ruleid: nexus-mass-assignment
  await prisma.user.update({ where: { id: me.id }, data: body });
  // ok: nexus-mass-assignment
  await prisma.user.update({ where: { id: me.id }, data: { name: body.name } });
  const cookieStore = await cookies();
  // ruleid: nexus-cookie-without-protection
  cookieStore.set('session', token, { httpOnly: true });
  // ok: nexus-cookie-without-protection
  cookieStore.set('session', token, { httpOnly: true, secure: true });
  // ok: nexus-cookie-without-protection
  cache.set('session', token);
}

export async function search(formData: FormData) {
  'use server';
  // ruleid: nexus-sql-injection
  return db.execute('SELECT * FROM lots WHERE city = ' + formData.get('city'));
}
