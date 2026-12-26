// Fixture for tests/test_rules.py. "ruleid: X" means rule X must report the next
// line, "ok: X" that it must not. Every value below is made up.
const cp = require('child_process');
const { exec } = require('child_process');

// ---- injection ----
app.get('/a', async (req, res) => {
  const { id } = req.params;
  const sql = "SELECT * FROM t WHERE id = " + id;
  // ruleid: nexus-sql-injection
  await db.query(sql);
  // ruleid: nexus-sql-injection
  await sequelize.query(`SELECT * FROM t WHERE id = ${req.query.id}`);
  // ok: nexus-sql-injection
  await db.query('SELECT * FROM t WHERE id = $1', [id]);
  // ok: nexus-sql-injection
  await db.query('SELECT * FROM t LIMIT ' + Number(req.query.n));
  // ruleid: nexus-sql-injection
  await prisma.$queryRawUnsafe('SELECT ' + req.query.col);
  // ok: nexus-sql-injection
  await prisma.$queryRaw`SELECT * FROM t WHERE id = ${id}`;
});

function byName(name) {
  // ruleid: nexus-sql-string-building
  db.query(`SELECT * FROM t WHERE name = '${name}'`);
  // ok: nexus-sql-string-building
  db.query(`SELECT * FROM ${TABLE_NAME} WHERE name = ?`, [name]);
  // ok: nexus-sql-string-building
  return cache.query(`user:${name}`);
}

app.post('/login', async (req, res) => {
  // ruleid: nexus-nosql-injection
  await User.findOne({ email: req.body.email, password: req.body.password });
  // ok: nexus-nosql-injection
  await User.findOne({ email: String(req.body.email) });
  // ok: nexus-nosql-injection
  await User.findOne({ email: { $eq: req.body.email } });
  // ok: nexus-nosql-injection
  await User.findOne({ where: { email: req.body.email } });
  // ok: nexus-nosql-injection
  await User.findOne({ _id: req.params.id });
  // ok: nexus-nosql-injection
  const hit = list.find(x => x.id === req.body.id);
  // ruleid: nexus-nosql-where
  await User.find({ $where: `this.name == '${req.body.name}'` });
  // ok: nexus-nosql-where
  await User.find({ $where: 'this.a > this.b' });
});

app.get('/ping', (req, res) => {
  // ruleid: nexus-command-injection
  exec('ping ' + req.query.host);
  // ruleid: nexus-command-injection
  cp.execSync(`ping ${req.query.host}`);
  // ok: nexus-command-injection
  cp.spawn('ping', [req.query.host]);
  // ok: nexus-command-injection
  const m = pattern.exec(req.query.host);
  // ruleid: nexus-code-injection
  eval(req.query.code);
  // ok: nexus-code-injection
  eval('1 + 1');
});

// ---- files ----
app.get('/file/:name', (req, res) => {
  // ruleid: nexus-path-traversal
  res.sendFile(path.join(ROOT, req.params.name));
  // ok: nexus-path-traversal
  res.sendFile(req.params.name, { root: ROOT });
  // ok: nexus-path-traversal
  fs.readFile(path.join(ROOT, path.basename(req.params.name)), done);
  const full = path.resolve(ROOT, req.query.f);
  // ruleid: nexus-path-traversal
  fs.readFileSync(full);
  if (!full.startsWith(ROOT + path.sep)) return res.sendStatus(400);
  // ok: nexus-path-traversal
  fs.createReadStream(full).pipe(res);
});

multer.diskStorage({
  filename: (req, file, cb) => {
    // ruleid: nexus-upload-client-filename
    cb(null, file.originalname);
    // ok: nexus-upload-client-filename
    cb(null, crypto.randomUUID() + '.png');
  },
});

// ---- secrets ----
// ruleid: nexus-hardcoded-secret
const dbPassword = 'Tr0ub4dor-3';
// ok: nexus-hardcoded-secret
const apiKey = process.env.API_KEY;
// ok: nexus-hardcoded-secret
const secretKey = 'SHOP_SECRET_KEY';
// ruleid: nexus-hardcoded-secret
const adminPassword = 'WINTER_2024_X';
// ok: nexus-hardcoded-secret
const passwordLabel = 'Please enter it';
// ok: nexus-hardcoded-secret
const password = 'your-password-here';
const options = {
  // ruleid: nexus-hardcoded-secret
  client_secret: 'q8Zr51mmPa',
  // ok: nexus-hardcoded-secret
  password: 'Password is required',
};
// ruleid: nexus-hardcoded-signing-secret
jwt.sign({ id }, 'top', { expiresIn: '1h' });
// ok: nexus-hardcoded-signing-secret
jwt.sign({ id }, process.env.JWT_SECRET);
// ruleid: nexus-secret-fallback
const jwtSecret = process.env.JWT_SECRET || 'dev';
// ok: nexus-secret-fallback
const port = process.env.PORT || '3000';
// ruleid: nexus-credentials-in-url
mongoose.connect('mongodb://root:hunter2@db.internal/app');
// ok: nexus-credentials-in-url
mongoose.connect('mongodb://localhost/app');

// ---- configuration ----
// ruleid: nexus-cors-any-origin-with-credentials
app.use(cors({ origin: true, credentials: true }));
// ruleid: nexus-cors-any-origin-with-credentials
app.use(cors({ credentials: true, origin: (o, cb) => cb(null, true) }));
// ok: nexus-cors-any-origin-with-credentials
app.use(cors({ origin: ['https://a.example'], credentials: true }));
// ruleid: nexus-cors-wildcard
app.use(cors());
app.use((req, res, next) => {
  // ruleid: nexus-cors-reflected-origin
  res.setHeader('Access-Control-Allow-Origin', req.headers.origin);
  const origin = req.headers.origin;
  // ok: nexus-cors-reflected-origin
  if (ALLOWED.includes(origin)) res.setHeader('Access-Control-Allow-Origin', origin);
});
app.post('/session', (req, res) => {
  // ruleid: nexus-cookie-without-protection
  res.cookie('token', t);
  // ruleid: nexus-cookie-without-protection
  res.cookie('token', t, { httpOnly: true });
  // ruleid: nexus-cookie-without-protection
  res.cookie('sid', t, { secure: true, httpOnly: false });
  // ok: nexus-cookie-without-protection
  res.cookie('token', t, { secure: true, sameSite: 'lax', httpOnly: true });
  // ok: nexus-cookie-without-protection
  res.cookie('lang', 'ar');
});
// ruleid: nexus-session-cookie-settings
app.use(session({ secret: process.env.S, resave: false }));
// ruleid: nexus-session-cookie-settings
app.use(session({ secret: process.env.S, cookie: { maxAge: 1 } }));
// ok: nexus-session-cookie-settings
app.use(session({ secret: process.env.S, cookie: { maxAge: 1, secure: true } }));
// ruleid: nexus-jwt-unsafe-verification
jwt.verify(t, key, { algorithms: ['HS256', 'none'] });
// ruleid: nexus-jwt-unsafe-verification
jwt.verify(t, key, { ignoreExpiration: true });
// ok: nexus-jwt-unsafe-verification
jwt.verify(t, key, { algorithms: ['HS256'] });
// ruleid: nexus-tls-verification-disabled
const agent = new https.Agent({ rejectUnauthorized: false });

// ---- mass assignment ----
app.put('/me', async (req, res) => {
  // ruleid: nexus-mass-assignment
  await User.findByIdAndUpdate(req.user.id, req.body);
  // ruleid: nexus-mass-assignment
  await User.create({ ...req.body, active: true });
  // ok: nexus-mass-assignment
  await User.create({ name: req.body.name });
  // ok: nexus-mass-assignment
  crypto.createHash('sha256').update(req.body);
});

// ---- ssrf ----
app.post('/fetch', async (req, res) => {
  // ruleid: nexus-ssrf
  await axios.get(req.body.url);
  const { target } = req.body;
  // ruleid: nexus-ssrf
  await fetch(`https://${target}/status`);
  // ok: nexus-ssrf
  await fetch(`https://api.example.com/items/${req.params.id}`);
  // ok: nexus-ssrf
  await axios.get('https://api.example.com/items/' + req.params.id);
  // ok: nexus-ssrf
  await axios.get(`${process.env.API_URL}/items/${req.params.id}`);
  if (!HOSTS.includes(target)) return res.sendStatus(400);
  // ok: nexus-ssrf
  await fetch(`https://${target}/status`);
});
