
const express = require('express');
const app = express();
const PORT = process.env.PORT || 3000;

app.use(express.json());

// --- DUMMY DATA ---
const users = {
  "1": { id: 1, name: "Admin User", role: "admin" },
  "2": { id: 2, name: "Editor User", role: "editor" },
  "3": { id: 3, name: "Viewer User", role: "viewer" },
  "4": { id: 4, name: "Guest User", role: "guest" }
};

const documents = {
  "101": { id: 101, title: "Confidential Report", content: "Top Secret Data", allowedRoles: ["admin", "editor"] },
  "102": { id: 102, title: "Project Plan", content: "Project Details", allowedRoles: ["admin", "editor"] },
  "103": { id: 103, title: "Public Notice", content: "Public Information", allowedRoles: ["admin", "editor", "viewer"] }
};

let auditLog = [];

// --- AUTH MIDDLEWARE (Header + Browser Query) ---
function auth(req, res, next) {
  const userId = req.header('x-user-id') || req.query.userId;
  if (!userId) {
    return res.status(401).json({ error: "Not logged in. Send header x-user-id or ?userId=1" });
  }
  const user = users[userId];
  if (!user) {
    return res.status(401).json({ error: "Invalid User" });
  }
  req.user = user;
  next();
}

// --- ROUTES ---

// Home Route
app.get('/', (req, res) => {
  res.json({ message: "Document Access Control API is Live!" });
});

// Get Document - Protected Route
app.get('/documents/:id', auth, (req, res) => {
  const doc = documents[req.params.id];
  if (!doc) {
    return res.status(404).json({ error: "Document not found" });
  }

  // Check Role
  if (doc.allowedRoles.includes(req.user.role)) {
    auditLog.push({ user: req.user.name, role: req.user.role, document: doc.id, status: "GRANTED", time: new Date() });
    return res.json({ message: "Access Granted", user: req.user.name, role: req.user.role, document: doc });
  } else {
    auditLog.push({ user: req.user.name, role: req.user.role, document: doc.id, status: "DENIED", time: new Date() });
    return res.status(403).json({ error: "Access Denied. Your role cannot access this document", user: req.user.name, role: req.user.role });
  }
});

// Audit Log Route
app.get('/audit', (req, res) => {
  res.json({ auditLog: auditLog });
});

app.listen(PORT, () => {
  console.log(`Running on ${PORT}`);
});
