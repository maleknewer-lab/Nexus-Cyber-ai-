// Fixture for tests/test_rules.py, see app.js. Handlers that take the request apart in
// their parameters, and the mistakes around passwords, uploads and redirects.
import finale from 'finale-rest';

module.exports = function serveFile () {
  return ({ params, query }: Request, res: Response, next: NextFunction) => {
    // ruleid: nexus-path-traversal
    res.sendFile(path.resolve('files/', params.file));
    const file = query.file;
    if (!file.includes('/')) {
      // ok: nexus-path-traversal
      res.sendFile(path.resolve('files/', file));
    }
    // ok: nexus-path-traversal
    fs.readFileSync('./texts/' + query.key + '.info.yml', 'utf8');
    // ruleid: nexus-path-traversal
    fs.readFileSync('./texts/' + query.key + '.yml', 'utf8');
    const kind = query.name.split('.').pop();
    const ext = ['jpg', 'png'].includes(kind) ? kind : 'jpg';
    // ok: nexus-path-traversal
    fs.createWriteStream(`uploads/${user.id}.${ext}`);
  };
};

function runOrder ({ body }: Request, res: Response) {
  // ruleid: nexus-code-injection
  vm.runInContext(body.lines, sandbox);
  // ruleid: nexus-sql-injection
  sequelize.query(`SELECT * FROM o WHERE id = ${body.id}`);
}

const fetchImage = async ({ body }, res) => {
  // ruleid: nexus-ssrf
  await fetch(body.url);
};

// Not a request handler.
function area ({ body }, scale) {
  // ok: nexus-eval-variable
  return body.width * scale;
}

function saveUpload ({ file }: Request, res: Response) {
  // ok: nexus-path-traversal
  fs.open(path.join(os.tmpdir(), file.originalname), 'w', done);
  archive.on('entry', (entry) => {
    const name = entry.path;
    // ruleid: nexus-zip-slip
    entry.pipe(fs.createWriteStream('uploads/' + name));
    const full = path.resolve('uploads', name);
    if (!full.startsWith(UPLOADS)) return;
    // ok: nexus-zip-slip
    entry.pipe(fs.createWriteStream(full));
  });
}

// ---- code from text ----
function show (user) {
  // ruleid: nexus-eval-variable
  const name = eval(user.name);
  // ok: nexus-eval-variable
  eval('1 + 1');
}
app.post('/result', (req, res) => {
  // ruleid: nexus-template-options-from-request
  res.render('result', { ...req.body });
  // ruleid: nexus-template-options-from-request
  res.render('result', req.query, done);
  // ok: nexus-template-options-from-request
  res.render('result', { name: req.body.name });
});

// ---- access ----
// ruleid: nexus-commented-out-check
// app.put('/api/products/:id', security.isAuthorized())
// ok: nexus-commented-out-check
// app.get('/old', isAuthenticated, oldPage)
// ok: nexus-commented-out-check
// app.use('/static', express.static('public'))
// ruleid: nexus-generated-api-all-fields
finale.resource({ model: User, endpoints: ['/users'] });
// ok: nexus-generated-api-all-fields
router.resource({ model: User });

app.patch('/reviews', (req, res) => {
  // ruleid: nexus-nosql-injection, nexus-record-chosen-by-client
  reviews.update({ _id: req.body.id }, { $set: { message: req.body.message } }, { multi: true });
  // ruleid: nexus-record-chosen-by-client
  Review.update({ message: req.body.message }, { where: { id: req.body.id } });
  // ok: nexus-record-chosen-by-client
  Review.update({ message: req.body.message }, { where: { id: req.body.id, userId: req.user.id } });
  // ok: nexus-record-chosen-by-client
  Review.update({ seen: true }, { where: { id: req.body.id } });
  // ok: nexus-nosql-injection
  Answer.findOne({ include: [{ model: User, where: { email: req.body.email } }] });
  // ok: nexus-nosql-injection
  user.update({ password: req.body.password });
});
app.delete('/reviews', (req, res) => {
  if (typeof req.body.id !== 'string') {
    return res.sendStatus(400);
  }
  // ok: nexus-nosql-injection
  reviews.deleteOne({ _id: req.body.id });
});
app.patch('/posts', async (req, res) => {
  const post = await Post.findByPk(req.body.id);
  if (post.userId !== req.user.id) return res.sendStatus(403);
  // ok: nexus-record-chosen-by-client
  await Post.update({ text: req.body.text }, { where: { id: req.body.id } });
});

// ---- passwords ----
app.get('/change-password', (req, res) => {
  // ruleid: nexus-password-in-url
  const newPassword = req.query.new;
  // ok: nexus-password-in-url
  const repeatPassword = req.query.repeat;
  // ok: nexus-password-in-url
  const page = req.query.page;
  // ruleid: nexus-current-password-optional
  if (currentPassword && hash(currentPassword) !== user.password) {
    return res.sendStatus(401);
  }
  // ok: nexus-current-password-optional
  if (!currentPassword || hash(currentPassword) !== user.password) {
    return res.sendStatus(401);
  }
});
app.post('/reset', async (req, res) => {
  if (data != null && hmac(answer) === data.answer) {
    // ruleid: nexus-security-question-reset
    User.findByPk(data.userId).then((user) => { user?.update({ password: newPassword }).then(done); });
  }
  if (token === data.token) {
    // ok: nexus-security-question-reset
    user.update({ password: newPassword });
  }
  if (choice === quiz.answer) {
    // ok: nexus-security-question-reset
    user.update({ score: 1 });
  }
});
User.init({
  password: {
    type: DataTypes.STRING,
    set (plain: string) {
      // ruleid: nexus-password-without-rules
      this.setDataValue('password', hash(plain));
    },
  },
});
User.init({
  password: {
    type: DataTypes.STRING,
    set (plain: string) {
      validatePassword(plain);
      // ok: nexus-password-without-rules
      this.setDataValue('password', hash(plain));
    },
  },
});
User.init({
  password: {
    type: DataTypes.STRING,
    set (plain: string) {
      if (plain.length < 12) throw new Error('too short');
      // ok: nexus-password-without-rules
      this.setDataValue('password', hash(plain));
    },
  },
});
app.use('/login', rateLimit({
  max: 100,
  // ruleid: nexus-rate-limit-by-client-header
  keyGenerator ({ headers, ip }: { headers: any, ip: any }) { return headers['X-Forwarded-For'] ?? ip },
}));
app.use('/login', rateLimit({
  max: 100,
  // ruleid: nexus-rate-limit-by-client-header
  keyGenerator: (req) => req.headers['x-real-ip'],
}));
app.use('/login', rateLimit({
  max: 100,
  // ok: nexus-rate-limit-by-client-header
  keyGenerator: (req) => req.ip,
}));

// ---- redirects ----
app.get('/go', (req, res) => {
  // ruleid: nexus-open-redirect
  res.redirect(req.query.to);
  // ok: nexus-open-redirect
  res.redirect('/orders/' + req.query.id);
  // ok: nexus-open-redirect
  res.redirect(`/orders/${req.query.id}`);
  const next = req.query.next;
  if (!isAllowed(next)) return res.sendStatus(400);
  // ok: nexus-open-redirect
  res.redirect(next);
});
function isAllowed (url: string) {
  // ruleid: nexus-url-checked-by-substring
  if (url.includes(allowedUrl)) return true;
  // ruleid: nexus-url-checked-by-substring
  if (url.includes('https://shop.example')) return true;
  // ok: nexus-url-checked-by-substring
  if (allowedUrls.includes(url)) return true;
  // ok: nexus-url-checked-by-substring
  return url.includes('?');
}

// ---- settings ----
// ruleid: nexus-directory-listing
app.use('/ftp', serveIndex('ftp', { icons: true }));
// ok: nexus-directory-listing
app.use('/.well-known', serveIndex('.well-known'));
// ruleid: nexus-jwt-algorithm-not-fixed
app.use(expressJwt({ secret: publicKey }));
// ok: nexus-jwt-algorithm-not-fixed
app.use(expressJwt({ secret: publicKey, algorithms: ['RS256'] }));
// ok: nexus-insecure-random
const denyAll = () => expressJwt({ secret: '' + Math.random() } as any);
// ruleid: nexus-error-details-to-client
app.use(errorhandler());
if (process.env.NODE_ENV === 'development') {
  // ok: nexus-error-details-to-client
  app.use(errorhandler());
}
// ruleid: nexus-xml-external-entities
libxml.parseXml(data, { noblanks: true, noent: true });
// ok: nexus-xml-external-entities
libxml.parseXml(data, { noblanks: true });
app.post('/avatar', (req, res) => {
  // ok: nexus-path-traversal
  fs.unlink(req.files.photo.path, done);
  // ok: nexus-jwt-decoded-not-verified
  const header = jwt.decode(req.body.token, { complete: true }).header;
});
