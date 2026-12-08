const express = require('express');
const app = express();
app.use(express.json());

const users = {
  1: { id: 1, name: 'Admin', role: 'admin' },
  2: { id: 2, name: 'Editor', role: 'editor' },
  3: { id: 3, name: 'Viewer', role: 'viewer' },
  4: { id: 4, name: 'Guest', role: 'guest' }
};

const documents = {
  101: { id: 101, title: 'Project Report', ownerId: 1, content: 'Confidential Report' },
  102: { id: 102, title: 'Team Notes', ownerId: 2, content: 'Team Meeting Notes' },
  103: { id: 103, title: 'Public Doc', ownerId: 1, content: 'Public Information' }
};

let auditLog = [];

function auth(req, res, next) {
  const userId = req.header('x-user-id');
  if (!userId || !users[userId]) {
    auditLog.push({ time: new Date().toISOString(), user: userId || 'unknown', action: 'ACCESS_DENIED', reason: 'Not logged in', path: req.path });
    return res.status(401).json({ error: 'Not logged in. Send header x-user-id' });
  }
  req.user = users[userId];
  next();
}

function checkAccess(req, res, next) {
  const doc = documents[req.params.id];
  if (!doc) {
    return res.status(404).json({ error: 'Document not found' });
  }
  req.doc = doc;
  const user = req.user;
  if (user.role === 'admin') {
    return next();
  }
  if (user.role === 'editor') {
    return next();
  }
  if (user.role === 'viewer') {
    if (doc.id === 103) return next();
    auditLog.push({ time: new Date().toISOString(), user: user.id, action: 'ACCESS_DENIED', reason: 'Viewer cannot access this doc', path: req.path });
    return res.status(403).json({ error: 'Access Denied: Viewer can only access Doc 103' });
  }
  auditLog.push({ time: new Date().toISOString(), user: user.id, action: 'ACCESS_DENIED', reason: 'Guest has no access', path: req.path });
  return res.status(403).json({ error: 'Access Denied' });
}

app.get('/', (req, res) => {
  res.json({ message: 'Document Access Control API is Live!', users: users, documents: Object.keys(documents) });
});

app.get('/documents/:id', auth, checkAccess, (req, res) => {
  auditLog.push({ time: new Date().toISOString(), user: req.user.id, action: 'ACCESS_GRANTED', path: req.path, doc: req.doc.id });
  res.json({ message: 'Access Granted', user: req.user, document: req.doc });
});

app.get('/audit', (req, res) => {
  res.json(auditLog);
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log('Running on ' + PORT));
