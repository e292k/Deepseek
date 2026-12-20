cat > server.js << 'EOF'
const express = require('express');
const http = require('http');
const path = require('path');
const fs = require('fs');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const multer = require('multer');
const Database = require('better-sqlite3');
const { Server } = require('socket.io');

const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'nightshift-dev-secret-change-me';
const ADMIN_EMAILS = (process.env.ADMIN_EMAILS || 'admin@ornek.com').split(',').map(s => s.trim().toLowerCase());

const UPLOAD_DIR = path.join(__dirname, 'uploads');
if (!fs.existsSync(UPLOAD_DIR)) fs.mkdirSync(UPLOAD_DIR, { recursive: true });

const db = new Database(path.join(__dirname, 'nightshift.db'));
db.pragma('journal_mode = WAL');
db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    username TEXT UNIQUE NOT NULL,
    avatar TEXT,
    created_at INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS friends (
    user_id INTEGER, friend_id INTEGER,
    PRIMARY KEY (user_id, friend_id)
  );
  CREATE TABLE IF NOT EXISTS messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    from_id INTEGER NOT NULL, to_id INTEGER NOT NULL,
    text TEXT NOT NULL, ts INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS games (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL,
    description TEXT,
    tags TEXT,
    multi INTEGER DEFAULT 0,
    players TEXT,
    featured INTEGER DEFAULT 0,
    cover TEXT,
    html TEXT,
    filename TEXT,
    c1 TEXT, c2 TEXT, shape TEXT,
    created_at INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS saves (
    user_id INTEGER, game_id INTEGER, state TEXT,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (user_id, game_id)
  );
`);

function isAdminEmail(email) { return email && ADMIN_EMAILS.includes(String(email).toLowerCase()); }
function signToken(user) { return jwt.sign({ id: user.id, username: user.username, email: user.email }, JWT_SECRET, { expiresIn: '30d' }); }
function authMiddleware(req, res, next) {
  const h = req.headers.authorization || '';
  const t = h.startsWith('Bearer ') ? h.slice(7) : null;
  if (!t) return res.status(401).json({ ok: false, message: 'Token yok.' });
  try { req.user = jwt.verify(t, JWT_SECRET); next(); }
  catch (e) { return res.status(401).json({ ok: false, message: 'Geçersiz token.' }); }
}

const app = express();
app.use(cors());
app.use(express.json({ limit: '8mb' }));
app.use('/uploads', express.static(UPLOAD_DIR));
app.use(express.static(path.join(__dirname, 'public')));

const storage = multer.diskStorage({
  destination: (req, file, cb) => cb(null, UPLOAD_DIR),
  filename: (req, file, cb) => {
    const safe = Date.now() + '-' + Math.random().toString(36).slice(2, 8) + '-' + file.originalname.replace(/[^a-zA-Z0-9._-]/g, '_');
    cb(null, safe);
  }
});
const upload = multer({ storage, limits: { fileSize: 3 * 1024 * 1024 } });

app.post('/api/auth/register', async (req, res) => {
  const { email, password, username, avatar } = req.body || {};
  if (!email || !password || !username) return res.json({ ok: false, message: 'Eksik alan.' });
  if (password.length < 8) return res.json({ ok: false, message: 'Şifre en az 8 karakter.' });
  const uname = String(username).toLowerCase();
  const mail = String(email).toLowerCase();
  const exists = db.prepare('SELECT 1 FROM users WHERE email=? OR username=?').get(mail, uname);
  if (exists) return res.json({ ok: false, message: 'E-posta veya kullanıcı adı alınmış.' });
  const hash = await bcrypt.hash(password, 10);
  const info = db.prepare('INSERT INTO users (email,password_hash,username,avatar,created_at) VALUES (?,?,?,?,?)').run(mail, hash, uname, avatar || null, Date.now());
  const user = db.prepare('SELECT id,email,username,avatar FROM users WHERE id=?').get(info.lastInsertRowid);
  const token = signToken(user);
  res.json({ ok: true, token, user: { ...user, isAdmin: isAdminEmail(user.email) } });
});

app.post('/api/auth/login', async (req, res) => {
  const { identifier, password } = req.body || {};
  if (!identifier || !password) return res.json({ ok: false, message: 'Eksik alan.' });
  const id = String(identifier).trim().toLowerCase();
  const user = db.prepare('SELECT * FROM users WHERE email=? OR username=?').get(id, id);
  if (!user) return res.json({ ok: false, message: 'Kullanıcı bulunamadı.' });
  const ok = await bcrypt.compare(password, user.password_hash);
  if (!ok) return res.json({ ok: false, message: 'Şifre hatalı.' });
  const token = signToken(user);
  res.json({ ok: true, token, user: { id: user.id, email: user.email, username: user.username, avatar: user.avatar, isAdmin: isAdminEmail(user.email) } });
});

app.get('/api/auth/me', authMiddleware, (req, res) => {
  const user = db.prepare('SELECT id,email,username,avatar FROM users WHERE id=?').get(req.user.id);
  if (!user) return res.status(404).json({ ok: false });
  res.json({ ok: true, user: { ...user, isAdmin: isAdminEmail(user.email) } });
});

app.post('/api/auth/check-username', (req, res) => {
  const n = String((req.body && req.body.username) || '').toLowerCase();
  const reserved = ['admin','root','nightshift','mod','support','system'];
  if (reserved.includes(n)) return res.json({ available: false });
  const exists = db.prepare('SELECT 1 FROM users WHERE username=?').get(n);
  res.json({ available: !exists });
});

app.get('/api/users', authMiddleware, (req, res) => {
  const rows = db.prepare('SELECT id,username,avatar FROM users WHERE id<>? ORDER BY username LIMIT 500').all(req.user.id);
  res.json({ ok: true, users: rows });
});

app.get('/api/friends', authMiddleware, (req, res) => {
  const rows = db.prepare('SELECT u.id,u.username,u.avatar FROM friends f JOIN users u ON u.id = f.friend_id WHERE f.user_id=?').all(req.user.id);
  res.json({ ok: true, friends: rows });
});

app.post('/api/friends/add', authMiddleware, (req, res) => {
  const target = String((req.body && req.body.username) || '').toLowerCase();
  const t = db.prepare('SELECT id FROM users WHERE username=?').get(target);
  if (!t) return res.json({ ok: false, message: 'Kullanıcı yok.' });
  db.prepare('INSERT OR IGNORE INTO friends (user_id,friend_id) VALUES (?,?)').run(req.user.id, t.id);
  db.prepare('INSERT OR IGNORE INTO friends (user_id,friend_id) VALUES (?,?)').run(t.id, req.user.id);
  res.json({ ok: true });
});

app.post('/api/friends/remove', authMiddleware, (req, res) => {
  const target = String((req.body && req.body.username) || '').toLowerCase();
  const t = db.prepare('SELECT id FROM users WHERE username=?').get(target);
  if (!t) return res.json({ ok: false });
  db.prepare('DELETE FROM friends WHERE (user_id=? AND friend_id=?) OR (user_id=? AND friend_id=?)').run(req.user.id, t.id, t.id, req.user.id);
  res.json({ ok: true });
});

app.get('/api/messages/:username', authMiddleware, (req, res) => {
  const other = db.prepare('SELECT id FROM users WHERE username=?').get(String(req.params.username).toLowerCase());
  if (!other) return res.json({ ok: false });
  const rows = db.prepare(`SELECT m.*, uf.username AS from_username FROM messages m JOIN users uf ON uf.id = m.from_id WHERE (m.from_id=? AND m.to_id=?) OR (m.from_id=? AND m.to_id=?) ORDER BY m.ts ASC LIMIT 500`).all(req.user.id, other.id, other.id, req.user.id);
  res.json({ ok: true, messages: rows });
});

app.get('/api/games', (req, res) => {
  const rows = db.prepare('SELECT id,title,description,tags,multi,players,featured,cover,c1,c2,shape FROM games ORDER BY created_at DESC').all();
  const out = rows.map(g => ({ ...g, tags: g.tags ? JSON.parse(g.tags) : [], multi: !!g.multi, featured: !!g.featured, cover: g.cover ? '/uploads/' + g.cover : null }));
  res.json({ ok: true, games: out });
});

app.get('/api/games/:id/html', (req, res) => {
  const g = db.prepare('SELECT html FROM games WHERE id=?').get(req.params.id);
  if (!g) return res.status(404).send('Oyun bulunamadı.');
  res.type('text/html').send(g.html || '');
});

app.post('/api/games', authMiddleware, upload.fields([{ name: 'html', maxCount: 1 }, { name: 'cover', maxCount: 1 }]), (req, res) => {
  if (!isAdminEmail(req.user.email)) return res.status(403).json({ ok: false, message: 'Admin değilsin.' });
  const { title, description, tags, multi, players, featured } = req.body || {};
  if (!title) return res.json({ ok: false, message: 'Başlık yok.' });
  let htmlContent = '';
  if (req.files && req.files.html && req.files.html[0]) htmlContent = fs.readFileSync(req.files.html[0].path, 'utf8');
  else if (req.body.htmlInline) htmlContent = req.body.htmlInline;
  else return res.json({ ok: false, message: 'HTML gerekli.' });
  const coverFile = req.files && req.files.cover && req.files.cover[0] ? req.files.cover[0].filename : null;
  const colors = [['#7B2CBF','#D946EF'],['#3C096C','#9D4EDD'],['#5A189A','#C77DFF'],['#240046','#9D4EDD']];
  const col = colors[Math.floor(Math.random()*colors.length)];
  const shapes = ['rings','orbits','grid','tri'];
  const info = db.prepare(`INSERT INTO games (title,description,tags,multi,players,featured,cover,html,filename,c1,c2,shape,created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`).run(
    title, description || '', JSON.stringify((tags||'').split(',').map(s=>s.trim()).filter(Boolean)),
    multi === '1' || multi === true ? 1 : 0, players || '',
    featured === '1' || featured === true ? 1 : 0,
    coverFile, htmlContent,
    req.files && req.files.html ? req.files.html[0].originalname : 'inline',
    col[0], col[1], shapes[Math.floor(Math.random()*shapes.length)], Date.now()
  );
  res.json({ ok: true, id: info.lastInsertRowid });
});

app.delete('/api/games/:id', authMiddleware, (req, res) => {
  if (!isAdminEmail(req.user.email)) return res.status(403).json({ ok: false });
  db.prepare('DELETE FROM games WHERE id=?').run(req.params.id);
  res.json({ ok: true });
});

app.get('/api/saves/:gameId', authMiddleware, (req, res) => {
  const s = db.prepare('SELECT state FROM saves WHERE user_id=? AND game_id=?').get(req.user.id, req.params.gameId);
  res.json({ ok: true, state: s ? JSON.parse(s.state) : null });
});

app.post('/api/saves/:gameId', authMiddleware, (req, res) => {
  const state = JSON.stringify(req.body && req.body.state || {});
  db.prepare(`INSERT INTO saves (user_id, game_id, state, updated_at) VALUES (?,?,?,?) ON CONFLICT(user_id, game_id) DO UPDATE SET state=excluded.state, updated_at=excluded.updated_at`).run(req.user.id, req.params.gameId, state, Date.now());
  res.json({ ok: true });
});

const server = http.createServer(app);
const io = new Server(server, { cors: { origin: '*' } });
const online = new Map();
const rooms = new Map();

io.use((socket, next) => {
  const token = socket.handshake.auth && socket.handshake.auth.token;
  if (!token) return next(new Error('auth'));
  try { socket.user = jwt.verify(token, JWT_SECRET); next(); } catch (e) { next(new Error('auth')); }
});

io.on('connection', (socket) => {
  const u = socket.user;
  if (!online.has(u.id)) online.set(u.id, { username: u.username, sockets: new Set() });
  online.get(u.id).sockets.add(socket.id);
  io.emit('presence', { online: Array.from(online.values()).map(x => x.username) });

  socket.on('dm', ({ to, text }) => {
    if (!to || !text) return;
    const target = db.prepare('SELECT id FROM users WHERE username=?').get(String(to).toLowerCase());
    if (!target) return;
    db.prepare('INSERT INTO messages (from_id,to_id,text,ts) VALUES (?,?,?,?)').run(u.id, target.id, String(text).slice(0, 2000), Date.now());
    const payload = { from: u.username, to: String(to).toLowerCase(), text: String(text).slice(0, 2000), ts: Date.now() };
    const targetOnline = online.get(target.id);
    if (targetOnline) targetOnline.sockets.forEach(sid => io.to(sid).emit('dm', payload));
    socket.emit('dm', payload);
  });

  socket.on('room:create', ({ gameId }) => {
    const code = Math.random().toString(36).slice(2, 8).toUpperCase();
    socket.join('room:' + code);
    rooms.set(code, { code, gameId, host: u.username, players: [u.username] });
    socket.emit('room:created', { code, host: u.username, players: [u.username] });
  });

  socket.on('room:join', ({ code }) => {
    code = String(code || '').toUpperCase();
    const room = rooms.get(code);
    if (!room) return socket.emit('room:error', 'Oda yok.');
    if (!room.players.includes(u.username)) room.players.push(u.username);
    socket.join('room:' + code);
    io.to('room:' + code).emit('room:players', { code, players: room.players, host: room.host });
  });

  socket.on('room:leave', ({ code }) => {
    code = String(code || '').toUpperCase();
    const room = rooms.get(code);
    if (room) {
      room.players = room.players.filter(p => p !== u.username);
      if (!room.players.length) rooms.delete(code);
    }
    socket.leave('room:' + code);
    io.to('room:' + code).emit('room:players', { code, players: room ? room.players : [], host: room ? room.host : null });
  });

  socket.on('room:start', ({ code }) => {
    code = String(code || '').toUpperCase();
    const room = rooms.get(code);
    if (!room || room.host !== u.username) return;
    io.to('room:' + code).emit('room:start', { code, gameId: room.gameId });
  });

  socket.on('room:data', ({ code, data }) => {
    code = String(code || '').toUpperCase();
    socket.to('room:' + code).emit('room:data', { code, from: u.username, data });
  });

  socket.on('disconnect', () => {
    const entry = online.get(u.id);
    if (entry) { entry.sockets.delete(socket.id); if (!entry.sockets.size) online.delete(u.id); }
    io.emit('presence', { online: Array.from(online.values()).map(x => x.username) });
  });
});

server.listen(PORT, () => {
  console.log('✅ Nightshift çalışıyor: http://localhost:' + PORT);
  console.log('Admin:', ADMIN_EMAILS.join(', '));
});
EOF
