// ruleid: nexus-weak-hash
const hashed = crypto.createHash('md5').update(pw).digest('hex');
// ok: nexus-weak-hash
const etag = crypto.createHash('sha256').update(data).digest('hex');
// ruleid: nexus-insecure-random
const resetToken = Math.random().toString(36).slice(2);
// ok: nexus-insecure-random
const color = palette[Math.floor(Math.random() * 5)];
// ok: nexus-insecure-random
const token = crypto.randomBytes(32).toString('hex');
// ruleid: nexus-unsafe-deserialization
const obj = serialize.unserialize(cookie);
// ruleid: nexus-unsafe-deserialization
const doc = yaml.load(input);
// ok: nexus-unsafe-deserialization
const safe = yaml.load(input, { schema: yaml.FAILSAFE_SCHEMA });
// ok: nexus-unsafe-deserialization
const own = yaml.load(fs.readFileSync('./swagger.yml', 'utf8'));
// ok: nexus-unsafe-deserialization
const texts = yaml.load(fs.readFileSync('./texts/' + key + '.yml', 'utf8'));
