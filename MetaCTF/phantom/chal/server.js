const express = require('express');
const session = require('express-session');
const RedisStore = require('connect-redis').default;
const { createClient } = require('redis');
const crypto = require('crypto');
const path = require('path');
const fs = require('fs');
const { v4: uuidv4 } = require('uuid');
const cookieParser = require('cookie-parser');

const app = express();
const PORT = 3000;

const FLAG = (() => {
  try {
    return fs.readFileSync('/srv/flag.txt', 'utf8').trim();
  } catch {
    return 'MetaCTF{dev_default_phantom}';
  }
})();

const redisClient = createClient({ url: process.env.REDIS_URL || 'redis://localhost:6379' });
redisClient.connect().catch(console.error);

const sessionStore = new RedisStore({ client: redisClient });

app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));

app.use((req, res, next) => {
  const segments = req.path.split('/').map(seg => seg.split(';')[0]);
  const cleaned = segments.join('/');
  if (cleaned !== req.path) {
    req.url = cleaned + (req.url.includes('?') ? '?' + req.url.split('?')[1] : '');
  }
  next();
});

app.use(express.urlencoded({ extended: true }));
app.use(express.json());
app.use(cookieParser());
app.use(express.static(path.join(__dirname, 'public')));

app.use(session({
  store: sessionStore,
  secret: crypto.randomBytes(32).toString('hex'),
  resave: false,
  saveUninitialized: false,
  name: 'sid',
  cookie: {
    httpOnly: true,
    sameSite: 'lax',
    maxAge: 3600000
  }
}));

function generateNonce() {
  return crypto.randomBytes(16).toString('base64');
}

function sanitizeBio(input) {
  if (!input) return '';
  let s = input;
  s = s.replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, '');
  s = s.replace(/<script\b[^>]*>/gi, '');
  s = s.replace(/\bon\w+\s*=/gi, '');
  s = s.replace(/javascript:/gi, '');
  const forbidden = ['iframe', 'object', 'embed', 'form', 'input', 'textarea', 'select', 'button', 'base', 'svg', 'math'];
  for (const tag of forbidden) {
    const re = new RegExp(`<${tag}\\b[^>]*>`, 'gi');
    s = s.replace(re, '');
    const reClose = new RegExp(`</${tag}>`, 'gi');
    s = s.replace(reClose, '');
  }
  return s;
}

function requireAuth(req, res, next) {
  if (!req.session.user) {
    return res.redirect('/login');
  }
  next();
}

function requireAdmin(req, res, next) {
  if (!req.session.user || req.session.user.role !== 'admin') {
    return res.status(403).send('Forbidden');
  }
  next();
}

const users = new Map();
const adminToken = crypto.randomBytes(16).toString('hex');

(async function initAdmin() {
  const adminPass = crypto.randomBytes(20).toString('hex');
  users.set('admin', {
    username: 'admin',
    password: adminPass,
    role: 'admin',
    bio: 'System administrator',
    apiToken: adminToken
  });
  try {
    fs.writeFileSync('/tmp/admin_creds.txt', `admin:${adminPass}`);
  } catch {}
})();

app.get('/', (req, res) => {
  res.redirect(req.session.user ? '/dashboard' : '/login');
});

app.get('/login', (req, res) => {
  const nonce = generateNonce();
  res.render('login', { nonce, error: null });
});

app.post('/login', (req, res) => {
  const { username, password } = req.body;
  const user = users.get(username);
  if (!user || user.password !== password) {
    const nonce = generateNonce();
    return res.render('login', { nonce, error: 'Invalid credentials' });
  }
  req.session.user = {
    username: user.username,
    role: user.role,
    apiToken: user.apiToken
  };
  res.redirect('/dashboard');
});

app.get('/register', (req, res) => {
  const nonce = generateNonce();
  res.render('register', { nonce, error: null });
});

app.post('/register', (req, res) => {
  const { username, password } = req.body;
  if (!username || !password || username.length < 3 || password.length < 6) {
    const nonce = generateNonce();
    return res.render('register', { nonce, error: 'Username (3+) and password (6+) required' });
  }
  if (users.has(username)) {
    const nonce = generateNonce();
    return res.render('register', { nonce, error: 'Username taken' });
  }
  const apiToken = crypto.randomBytes(16).toString('hex');
  users.set(username, {
    username,
    password,
    role: 'user',
    bio: '',
    apiToken
  });
  req.session.user = { username, role: 'user', apiToken };
  res.redirect('/dashboard');
});

app.get('/dashboard', requireAuth, (req, res) => {
  const nonce = generateNonce();
  const user = users.get(req.session.user.username);
  const allUsers = [];
  for (const [name, u] of users) {
    allUsers.push({ username: name, bio: u.bio, role: u.role });
  }
  res.render('dashboard', {
    nonce,
    user,
    allUsers,
    csrfToken: req.session.id
  });
});

app.get('/profile/:username', (req, res) => {
  const nonce = generateNonce();
  const target = users.get(req.params.username);
  if (!target) return res.status(404).send('User not found');
  res.render('profile', {
    nonce,
    profile: {
      username: target.username,
      bio: target.bio,
      role: target.role
    },
    viewer: req.session.user || null
  });
});

app.post('/profile/update', requireAuth, (req, res) => {
  const { bio } = req.body;
  const user = users.get(req.session.user.username);
  if (!user) return res.status(404).send('User not found');
  user.bio = sanitizeBio(bio);
  res.redirect('/dashboard');
});

app.get('/admin/secrets', requireAdmin, (req, res) => {
  const token = req.query.token;
  if (!token || token !== req.session.user.apiToken) {
    return res.status(403).json({ error: 'Invalid API token' });
  }
  res.json({
    flag: FLAG,
    generatedAt: new Date().toISOString()
  });
});

app.get('/admin/panel', requireAdmin, (req, res) => {
  const nonce = generateNonce();
  res.render('admin', {
    nonce,
    user: req.session.user,
    adminToken
  });
});

app.post('/admin/visit', requireAuth, (req, res) => {
  const { url } = req.body;
  if (!url || typeof url !== 'string') {
    return res.status(400).json({ error: 'URL required' });
  }
  try {
    const parsed = new URL(url);
    if (!['http:', 'https:'].includes(parsed.protocol)) {
      return res.status(400).json({ error: 'Only HTTP(S) URLs allowed' });
    }
  } catch {
    return res.status(400).json({ error: 'Invalid URL' });
  }
  const visitId = uuidv4();
  redisClient.lPush('visit_queue', JSON.stringify({ id: visitId, url, ts: Date.now() }))
    .then(() => res.json({ status: 'queued', visitId }))
    .catch(() => res.status(500).json({ error: 'Queue error' }));
});

app.get('/debug/sessions', async (req, res) => {
  try {
    const keys = await redisClient.keys('sess:*');
    const sessions = keys.map(k => ({
      id: k.replace('sess:', ''),
      keyName: k
    }));
    res.json({ count: sessions.length, sessions });
  } catch (e) {
    res.status(500).json({ error: 'Redis error' });
  }
});

app.get('/api/user/:username', (req, res) => {
  const target = users.get(req.params.username);
  if (!target) return res.status(404).json({ error: 'Not found' });
  res.json({
    username: target.username,
    role: target.role,
    bio: target.bio,
    memberSince: '2026-01-01'
  });
});

app.get('/redirect', (req, res) => {
  let target = req.query.url || '/';
  if (target.startsWith('//') || target.includes('://')) {
    const allowed = ['localhost', '127.0.0.1'];
    try {
      const parsed = new URL(target, 'http://localhost');
      if (!allowed.includes(parsed.hostname)) {
        target = '/';
      }
    } catch {
      target = '/';
    }
  }
  res.redirect(target);
});

app.get('/healthz', (req, res) => {
  res.json({ status: 'ok', ts: Date.now() });
});

app.listen(PORT, '0.0.0.0', () => {
  console.log(`App listening on port ${PORT}`);
});
