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

// Private page where you read your requests: open /admin and type your ADMIN_TOKEN
const ADMIN_HTML = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex"><title>Requests</title>
<style>body{font:16px system-ui;background:#000;color:#eee;max-width:720px;margin:0 auto;padding:20px}input,button{font:inherit;padding:12px;border-radius:10px;border:1px solid #444;background:#111;color:#fff;width:100%;margin:6px 0}button{cursor:pointer;background:#eee;color:#000;font-weight:700}.c{border:1px solid #333;border-radius:14px;padding:16px;margin:14px 0;background:#111}.c p{white-space:pre-wrap}.m{color:#999;font-size:14px}</style></head>
<body><h1>Customer requests</h1><input id="t" type="password" placeholder="Admin password" autocomplete="current-password"><button id="b">Show requests</button><p id="s" class="m"></p><div id="l"></div><script src="/admin.js"></script></body></html>`;
const ADMIN_JS = `document.getElementById("b").addEventListener("click",function(){
var s=document.getElementById("s"),l=document.getElementById("l");s.textContent="Loading...";
fetch("/api/requests",{headers:{Authorization:"Bearer "+document.getElementById("t").value}}).then(function(r){
if(r.status===401){s.textContent="Wrong password.";return null}return r.json()}).then(function(rows){
if(!rows)return;l.textContent="";s.textContent=rows.length+" request(s)";
rows.forEach(function(x){var c=document.createElement("div");c.className="c";
var h=document.createElement("h3");h.textContent=x.name+" wants "+x.need;
var p=document.createElement("p");p.textContent=x.message;
var m=document.createElement("div");m.className="m";
m.textContent=[x.email,x.phone,x.budget,x.timeline,new Date(x.created).toLocaleString()].filter(Boolean).join(" | ");
c.appendChild(h);c.appendChild(p);c.appendChild(m);l.appendChild(c)})}).catch(function(){s.textContent="Could not reach the server. Try again in a minute."})});`;
app.get("/admin", rateLimit({ windowMs: 6e4, max: 30 }), (q, r) => r.set("Cache-Control", "no-store").type("html").send(ADMIN_HTML));
app.get("/admin.js", (q, r) => r.set("Cache-Control", "no-store").type("js").send(ADMIN_JS));

app.listen(process.env.PORT || 3000);
