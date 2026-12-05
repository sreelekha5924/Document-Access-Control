const express = require('express');
const app = express();
app.use(express.json());

// --- FAKE DB ---
const users = [
  { id: 1, name: 'Sreelekha', role: 'student' },
  { id: 2, name: 'Sir', role: 'teacher' },
  { id: 3, name: 'Admin', role: 'admin' },
];
const documents = [
  { id: 101, title: 'My Marks', ownerId: 1, isPrivate: true },
  { id: 102, title: 'Class Notes', ownerId: 2, isPrivate: false },
];
const auditLog = []; // Proof of who did what

// --- 1. LOGIN (simple, for demo) ---
// Header: x-user-id: 1
function authenticate(req, res, next) {
  const user = users.find(u => u.id == req.headers['x-user-id']);
  if (!user) return res.status(401).json({ error: 'Not logged in' });
  req.user = user;
  next();
}

// --- 2. AUTHORISATION - Explainable, in your own code ---
function canAccess(user, doc) {
  // Rule 1: Admin can see everything
  if (user.role === 'admin') return { allowed: true, reason: 'Admin can access all' };
  // Rule 2: Owner can see own private doc
  if (doc.ownerId === user.id) return { allowed: true, reason: 'Owner of document' };
  // Rule 3: Public doc, anyone logged in can see
  if (!doc.isPrivate) return { allowed: true, reason: 'Document is public' };
  // Rule 4: Otherwise DENY
  return { allowed: false, reason: 'Not owner, not admin, document is private' };
}

function authorize(action) {
  return (req, res, next) => {
    const doc = documents.find(d => d.id == req.params.id);
    if (!doc) return res.status(404).json({ error: 'Document not found' });

    const decision = canAccess(req.user, doc);

    // --- 3. AUDIT LOG - Prove who did what ---
    auditLog.push({
      time: new Date().toISOString(),
      user: req.user.name,
      userId: req.user.id,
      action: action,
      docId: doc.id,
      allowed: decision.allowed,
      reason: decision.reason
    });

    if (!decision.allowed) {
      return res.status(403).json({ error: 'Forbidden', reason: decision.reason });
    }
    req.doc = doc;
    next();
  };
}

// --- ROUTES ---
app.get('/documents/:id', authenticate, authorize('READ'), (req, res) => {
  res.json({ document: req.doc, message: 'Access granted' });
});

// See proof log - only admin
app.get('/audit', authenticate, (req, res) => {
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'Only admin can see audit log' });
  res.json(auditLog);
});

app.listen(3000, () => console.log('Running on http://localhost:3000')); I 
