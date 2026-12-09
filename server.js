"use strict";
const express = require("express"), helmet = require("helmet"), cors = require("cors");
const rateLimit = require("express-rate-limit"), Database = require("better-sqlite3"), crypto = require("crypto");

const db = new Database(process.env.DB_FILE || "requests.db");
db.exec(`CREATE TABLE IF NOT EXISTS requests(
  id INTEGER PRIMARY KEY, created INTEGER, name TEXT, email TEXT, phone TEXT,
  need TEXT, budget TEXT, timeline TEXT, message TEXT, status TEXT DEFAULT 'new')`);
const insert = db.prepare(
  "INSERT INTO requests(created,name,email,phone,need,budget,timeline,message) VALUES(?,?,?,?,?,?,?,?)");

const app = express();
app.disable("x-powered-by");
app.use(helmet());
app.use(express.json({ limit: "10kb" }));
app.use(cors({ origin: process.env.SITE_ORIGIN || false, methods: ["POST"] }));

const clean = (s, n) => String(s || "").replace(/[\u0000-\u001f\u007f<>]/g, " ").replace(/\s+/g, " ").trim().slice(0, n);
const same = (a, b) => { const x = Buffer.from(a), y = Buffer.from(b); return x.length === y.length && crypto.timingSafeEqual(x, y); };

// Customers send requests here: 5 per hour per IP
app.post("/api/requests", rateLimit({ windowMs: 36e5, max: 5 }), (req, res) => {
  const b = req.body || {};
  if (b.website) return res.json({ ok: true }); // spam trap
  const r = { name: clean(b.name, 80), email: clean(b.email, 120), phone: clean(b.phone, 30),
    need: clean(b.need, 40), budget: clean(b.budget, 40), timeline: clean(b.timeline, 40), message: clean(b.message, 1500) };
  if (r.name.length < 2 || r.message.length < 10) return res.status(400).json({ error: "Name and project details are required." });
  if (r.email && !/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(r.email)) return res.status(400).json({ error: "Invalid email." });
  insert.run(Date.now(), r.name, r.email, r.phone, r.need, r.budget, r.timeline, r.message);
  notify(r).catch(() => {});
  res.json({ ok: true });
});

// Only you can read them: send header  Authorization: Bearer <ADMIN_TOKEN>
app.get("/api/requests", rateLimit({ windowMs: 6e4, max: 20 }), (req, res) => {
  const t = (req.get("authorization") || "").replace(/^Bearer /, "");
  if (!process.env.ADMIN_TOKEN || !same(t, process.env.ADMIN_TOKEN)) return res.sendStatus(401);
  res.json(db.prepare("SELECT * FROM requests ORDER BY created DESC LIMIT 200").all());
});

// Emails every new request to you. Your address stays on the server, never in the website.
async function notify(r) {
  if (!process.env.SMTP_URL) return;
  const mail = require("nodemailer").createTransport(process.env.SMTP_URL);
  await mail.sendMail({ from: process.env.MAIL_FROM, to: process.env.NOTIFY_EMAIL,
    subject: "New request: " + r.need,
    text: Object.entries(r).map(([k, v]) => k + ": " + v).join("\n") });
}

app.listen(process.env.PORT || 3000);
