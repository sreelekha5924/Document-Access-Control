# Document Access Control

Secure document access control system with RBAC, ownership checks and audit logging. Only authorized users can access private docs, every decision is explained.

## Problem
Wrong person should NOT be able to reach a private document. Every access must be proved.

## How Auth Works - In My Own Code

I use 2 steps in `server.js`:

**1. Authentication - Who are you?**
Header `x-user-id` is checked. If user not found -> `401 Not logged in`.

**2. Authorisation - Can you access this?**
Function `canAccess(user, doc)` has 4 rules:
- Rule 1: If `role === 'admin'` -> ALLOW, reason: Admin can access all
- Rule 2: If `doc.ownerId === user.id` -> ALLOW, reason: Owner of document
- Rule 3: If `doc.isPrivate === false` -> ALLOW, reason: Document is public
- Rule 4: Else -> DENY, reason: Not owner, not admin, document is private

Every decision returns `allowed + reason`, so it is explainable.

## Audit Log - Proof of Who Did What

Every request to `/documents/:id` is stored in `auditLog`:
`time, user, userId, action, docId, allowed, reason`

Only admin can see it via `GET /audit`.

## How to Run
