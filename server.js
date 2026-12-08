const express = require('express');
const session = require('express-session');
const bcrypt = require('bcryptjs');
const multer = require('multer');
const { Pool } = require('pg');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 3000;
const pool = new Pool({ connectionString: process.env.DATABASE_URL, ssl: { rejectUnauthorized: false } });
const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: 5 * 1024 * 1024 } });

app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(session({ secret: process.env.SESSION_SECRET || 'trustvault-secret-change-me', resave: false, saveUninitialized: false, cookie: { httpOnly: true, sameSite: 'lax' } }));

// --- DB SETUP ---
async function initDB() {
  await pool.query(`CREATE TABLE IF NOT EXISTS users(id SERIAL PRIMARY KEY, email TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL, created_at TIMESTAMPTZ DEFAULT NOW())`);
  await pool.query(`CREATE TABLE IF NOT EXISTS documents(id SERIAL PRIMARY KEY, owner_id INT REFERENCES users(id), filename TEXT NOT NULL, mimetype TEXT, data BYTEA, created_at TIMESTAMPTZ DEFAULT NOW())`);
  await pool.query(`CREATE TABLE IF NOT EXISTS shares(id SERIAL PRIMARY KEY, doc_id INT REFERENCES documents(id) ON DELETE CASCADE, shared_with_id INT REFERENCES users(id), permission TEXT CHECK(permission IN ('view','download')), created_by INT REFERENCES users(id), created_at TIMESTAMPTZ DEFAULT NOW(), UNIQUE(doc_id, shared_with_id))`);
  await pool.query(`CREATE TABLE IF NOT EXISTS audit_log(id SERIAL PRIMARY KEY, user_id INT, doc_id INT, action TEXT NOT NULL, detail TEXT, created_at TIMESTAMPTZ DEFAULT NOW())`);
  console.log('DB ready');
}
initDB();

async function audit(userId, docId, action, detail='') {
  await pool.query('INSERT INTO audit_log(user_id, doc_id, action, detail) VALUES($1,$2,$3,$4)', [userId, docId, action, detail]);
}
function requireLogin(req,res,next){ if(!req.session.userId) return res.status(401).json({error:'Login required'}); next(); }

// --- AUTH ---
app.post('/api/auth/signup', async (req,res)=>{
  const {email,password}=req.body;
  if(!email||!password) return res.status(400).json({error:'Email & password required'});
  const hash = await bcrypt.hash(password,10);
  try{
    const r = await pool.query('INSERT INTO users(email,password_hash) VALUES($1,$2) RETURNING id,email',[email.toLowerCase(),hash]);
    req.session.userId=r.rows[0].id;
    await audit(r.rows[0].id,null,'SIGNUP','');
    res.json({ok:true,user:r.rows[0]});
  }catch(e){ res.status(400).json({error:'Email already exists'}); }
});
app.post('/api/auth/login', async (req,res)=>{
  const {email,password}=req.body;
  const r = await pool.query('SELECT * FROM users WHERE email=$1',[email.toLowerCase()]);
  if(!r.rows[0]) return res.status(401).json({error:'Invalid login'});
  const ok = await bcrypt.compare(password, r.rows[0].password_hash);
  if(!ok) return res.status(401).json({error:'Invalid login'});
  req.session.userId=r.rows[0].id;
  await audit(r.rows[0].id,null,'LOGIN','');
  res.json({ok:true,user:{id:r.rows[0].id,email:r.rows[0].email}});
});
app.post('/api/auth/logout', (req,res)=>{ req.session.destroy(()=>res.json({ok:true})); });
app.get('/api/auth/me', async (req,res)=>{
  if(!req.session.userId) return res.json({user:null});
  const r=await pool.query('SELECT id,email FROM users WHERE id=$1',[req.session.userId]);
  res.json({user:r.rows[0]});
});

// --- HELPER: CHECK ACCESS SERVER-SIDE ---
async function canAccess(userId, docId){
  const doc = await pool.query('SELECT * FROM documents WHERE id=$1',[docId]);
  if(!doc.rows[0]) return {allowed:false, reason:'not_found'};
  if(doc.rows[0].owner_id===userId) return {allowed:true, permission:'download', doc:doc.rows[0], isOwner:true};
  const s = await pool.query('SELECT * FROM shares WHERE doc_id=$1 AND shared_with_id=$2',[docId,userId]);
  if(!s.rows[0]) return {allowed:false, reason:'no_access'};
  return {allowed:true, permission:s.rows[0].permission, doc:doc.rows[0], isOwner:false};
}

// --- DOCUMENTS ---
app.post('/api/documents', requireLogin, upload.single('file'), async (req,res)=>{
  if(!req.file) return res.status(400).json({error:'No file'});
  const r = await pool.query('INSERT INTO documents(owner_id,filename,mimetype,data) VALUES($1,$2,$3,$4) RETURNING id,filename,created_at',[req.session.userId, req.file.originalname, req.file.mimetype, req.file.buffer]);
  await audit(req.session.userId, r.rows[0].id, 'UPLOAD', req.file.originalname);
  res.json({ok:true, doc:r.rows[0]});
});
app.get('/api/documents/mine', requireLogin, async (req,res)=>{
  const r = await pool.query('SELECT id,filename,mimetype,created_at FROM documents WHERE owner_id=$1 ORDER BY id DESC',[req.session.userId]);
  res.json(r.rows);
});
app.get('/api/documents/shared', requireLogin, async (req,res)=>{
  const r = await pool.query(`SELECT d.id,d.filename,d.mimetype,s.permission,u.email as owner_email FROM documents d JOIN shares s ON s.doc_id=d.id JOIN users u ON u.id=d.owner_id WHERE s.shared_with_id=$1`,[req.session.userId]);
  res.json(r.rows);
});
// VIEW - G3: view or download allowed
app.get('/api/documents/:id/view', requireLogin, async (req,res)=>{
  const c = await canAccess(req.session.userId, req.params.id);
  if(!c.allowed) return res.status(403).json({error:'Access Denied'});
  await audit(req.session.userId, req.params.id, 'VIEW', '');
  res.set('Content-Type', c.doc.mimetype || 'application/octet-stream');
  res.send(c.doc.data);
});
// DOWNLOAD - G3: only download permission or owner
app.get('/api/documents/:id/download', requireLogin, async (req,res)=>{
  const c = await canAccess(req.session.userId, req.params.id);
  if(!c.allowed) return res.status(403).json({error:'Access Denied'});
  if(c.permission!=='download') return res.status(403).json({error:'View only - Download not allowed'});
  await audit(req.session.userId, req.params.id, 'DOWNLOAD', '');
  res.set('Content-Disposition', `attachment; filename="${c.doc.filename}"`);
  res.send(c.doc.data);
});
// SHARE - G4: owner only
app.post('/api/documents/:id/share', requireLogin, async (req,res)=>{
  const {email, permission} = req.body;
  const doc = await pool.query('SELECT * FROM documents WHERE id=$1',[req.params.id]);
  if(!doc.rows[0]) return res.status(404).json({error:'Not found'});
  if(doc.rows[0].owner_id!==req.session.userId) return res.status(403).json({error:'Only owner can share'});
  const u = await pool.query('SELECT id FROM users WHERE email=$1',[email.toLowerCase()]);
  if(!u.rows[0]) return res.status(404).json({error:'User not found'});
  await pool.query(`INSERT INTO shares(doc_id,shared_with_id,permission,created_by) VALUES($1,$2,$3,$4) ON CONFLICT(doc_id,shared_with_id) DO UPDATE SET permission=EXCLUDED.permission`,[req.params.id,u.rows[0].id,permission,req.session.userId]);
  await audit(req.session.userId, req.params.id, 'SHARE', `to ${email} as ${permission}`);
  res.json({ok:true});
});
// REVOKE - G2: immediate, owner only
app.post('/api/documents/:id/revoke', requireLogin, async (req,res)=>{
  const {email} = req.body;
  const doc = await pool.query('SELECT * FROM documents WHERE id=$1',[req.params.id]);
  if(!doc.rows[0]) return res.status(404).json({error:'Not found'});
  if(doc.rows[0].owner_id!==req.session.userId) return res.status(403).json({error:'Only owner can revoke'});
  const u = await pool.query('SELECT id FROM users WHERE email=$1',[email.toLowerCase()]);
  if(u.rows[0]) await pool.query('DELETE FROM shares WHERE doc_id=$1 AND shared_with_id=$2',[req.params.id,u.rows[0].id]);
  await audit(req.session.userId, req.params.id, 'REVOKE', `revoked ${email}`);
  res.json({ok:true});
});
// DELETE - owner only
app.delete('/api/documents/:id', requireLogin, async (req,res)=>{
  const doc = await pool.query('SELECT * FROM documents WHERE id=$1',[req.params.id]);
  if(!doc.rows[0]) return res.status(404).json({error:'Not found'});
  if(doc.rows[0].owner_id!==req.session.userId) return res.status(403).json({error:'Only owner can delete'});
  await pool.query('DELETE FROM documents WHERE id=$1',[req.params.id]);
  await audit(req.session.userId, req.params.id, 'DELETE', '');
  res.json({ok:true});
});
// AUDIT - G5: owner can see own doc audit, append-only (no delete endpoint)
app.get('/api/documents/:id/audit', requireLogin, async (req,res)=>{
  const doc = await pool.query('SELECT * FROM documents WHERE id=$1',[req.params.id]);
  if(!doc.rows[0]) return res.status(404).json({error:'Not found'});
  if(doc.rows[0].owner_id!==req.session.userId) return res.status(403).json({error:'Only owner can view audit'});
  const r = await pool.query(`SELECT a.*, u.email FROM audit_log a LEFT JOIN users u ON u.id=a.user_id WHERE a.doc_id=$1 ORDER BY a.id ASC`,[req.params.id]);
  res.json(r.rows);
});
app.get('/api/audit/me', requireLogin, async (req,res)=>{
  const r = await pool.query(`SELECT * FROM audit_log WHERE user_id=$1 ORDER BY id DESC LIMIT 100`,[req.session.userId]);
  res.json(r.rows);
});

// --- FRONTEND ---
app.get('/', (req,res)=> res.sendFile(path.join(__dirname,'index.html')));
app.listen(PORT, ()=> console.log('Running '+PORT));
