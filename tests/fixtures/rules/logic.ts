// Fixture for tests/test_rules.py, see app.js. Mistakes in the logic of an application.
import multer from 'multer';

export const whoami = (req: Request, res: Response) => {
  const user = sessions.get(req.cookies.token);
  // ruleid: nexus-user-data-over-jsonp
  res.jsonp({ email: user.email });
};
export const weather = (req: Request, res: Response) => {
  // ok: nexus-user-data-over-jsonp
  res.jsonp({ degrees: 21 });
};

export const checkCaptcha = (req: Request, res: Response, next: NextFunction) => {
  Captcha.findOne({ where: { id: Number(req.body.captchaId) } }).then((captcha) => {
    // ruleid: nexus-one-time-code-reusable
    if (captcha && req.body.captcha === captcha.answer) next();
    else res.sendStatus(401);
  });
};
export const checkOtp = async (req: Request, res: Response) => {
  const saved = await Otp.findOne({ where: { userId: Number(req.user.id) } });
  // ok: nexus-one-time-code-reusable
  if (req.body.otp !== saved.value) return res.sendStatus(401);
  await saved.destroy();
  res.json({ ok: true });
};

export const memories = async (req: Request, res: Response) => {
  // ruleid: nexus-user-record-included
  const all = await Memory.findAll({ include: [UserModel] });
  res.status(200).json({ data: all });
};
export const comments = async (req: Request, res: Response) => {
  // ruleid: nexus-user-record-included
  const found = await prisma.comment.findMany({ include: { author: true } });
  res.json(found);
};
export const names = async (req: Request, res: Response) => {
  // ok: nexus-user-record-included
  const found = await prisma.comment.findMany({ include: { author: { select: { name: true } } } });
  res.json(found);
};
export const count = async (req: Request, res: Response) => {
  // ok: nexus-user-record-included
  const found = await prisma.comment.findMany({ include: { author: true } });
  res.json({ mine: found.filter((c) => c.author.id === req.user.id).length });
};

export const generateCoupon = (percent: number) => {
  // ruleid: nexus-code-encoded-not-signed
  return z85.encode('JAN26-' + percent);
};
export const createVoucher = (percent: number) => {
  const mac = crypto.createHmac('sha256', process.env.KEY as string).update(String(percent)).digest('hex');
  // ok: nexus-code-encoded-not-signed
  return Buffer.from(percent + '.' + mac).toString('base64');
};

export function download (file: string, res: Response) {
  if (file.endsWith('.md')) {
    file = cutOffNullByte(file);
    // ruleid: nexus-changed-after-check
    res.sendFile(path.resolve('docs/', file));
  }
}
export function downloadSafely (file: string, res: Response) {
  file = cutOffNullByte(file);
  if (file.endsWith('.md')) {
    // ok: nexus-changed-after-check
    res.sendFile(path.resolve('docs/', file));
  }
}

// ruleid: nexus-upload-any-type
const anything = multer({ storage: multer.memoryStorage() });
// ok: nexus-upload-any-type
const pictures = multer({ storage: multer.memoryStorage(), fileFilter: onlyPictures });

export async function book (spot, count) {
  const row = await prisma.garage.findUnique({ where: { id: spot } });
  // ruleid: nexus-stock-lost-update
  const left = row.available - count;
  await prisma.garage.update({ where: { id: spot }, data: { available: left } });
  // ok: nexus-stock-lost-update
  await prisma.garage.update({ where: { id: spot }, data: { available: { decrement: count } } });
}
export async function report (row) {
  // ok: nexus-stock-lost-update
  const missing = row.quantity - 5;
  return { quantity: missing };
}

export async function like (id, email) {
  const review = await reviews.findOne({ _id: id });
  // ruleid: nexus-list-lost-update
  const likedBy = review.likedBy;
  likedBy.push(email);
  await reviews.updateOne({ _id: id }, { $set: { likedBy } });
  // ok: nexus-list-lost-update
  await reviews.updateOne({ _id: id }, { $addToSet: { likedBy: email } });
}
