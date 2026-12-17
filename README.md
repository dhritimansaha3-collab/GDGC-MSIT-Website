# GDGC MSIT landing page

Node.js + Express + SQLite (better-sqlite3). Passwords are hashed with bcrypt; sessions use an httpOnly JWT cookie.

## Run
```
npm install
ADMIN_EMAIL=you@example.com ADMIN_PASSWORD='a-strong-password' JWT_SECRET='long-random-string' npm start
```
Open http://localhost:3000. Without env vars, the admin defaults to `admin@gdgcmsit.dev` / `ChangeMe@123`. Change these before submitting or deploying.

## Where things are
- `server.js`: API (`/api/register`, `/api/login`, `/api/admin/login`, `/api/admin/members`) and the SQLite `users` table (`data.db`, created on first run).
- `public/index.html`: the whole frontend (landing page, light/dark toggle, auth forms, admin dashboard).

## Before you submit
- Replace the placeholder events, quotes and team initials with real content and official photos from the GDGC MSIT LinkedIn (save them in `public/img/`).
- Update the footer social links.
