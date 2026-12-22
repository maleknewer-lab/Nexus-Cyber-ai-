import jwt from 'jsonwebtoken';

export async function handler(req: Request, res: Response) {
  // ruleid: nexus-client-controlled-role
  if (req.body.role === 'admin') return res.json(await everything());
  // ruleid: nexus-client-controlled-role
  if (req.headers['x-user-role'] !== 'admin') return res.sendStatus(403);
  // ruleid: nexus-client-controlled-role
  if (req.query.isAdmin) { return res.json(await everything()); }
  // ok: nexus-client-controlled-role
  if (req.user.role === 'admin') return res.json(await everything());
  // ok: nexus-client-controlled-role
  if (req.body.name === 'x') return res.sendStatus(400);
  // ruleid: nexus-jwt-decoded-not-verified
  const claims = jwt.decode(req.cookies.token);
  // ok: nexus-jwt-decoded-not-verified
  const checked = jwt.verify(req.cookies.token, process.env.KEY as string);
  // ruleid: nexus-hardcoded-signing-secret
  return crypto.createHmac('sha256', 'pepper').update(String(checked));
}
