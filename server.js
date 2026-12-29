// VulnPiano: owner-only server. No dependencies.
// Set OWNER_USER and OWNER_PASSWORD in Render's Environment tab, never in this file.
const http = require("http");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const { OWNER_USER, OWNER_PASSWORD } = process.env;
if (!OWNER_USER || !OWNER_PASSWORD || OWNER_PASSWORD.length < 12) {
  console.error("Set OWNER_USER and OWNER_PASSWORD (12+ characters).");
  process.exit(1);
}

const APP = fs.readFileSync(path.join(__dirname, "app.html"), "utf8");
const LOGIN = fs.readFileSync(path.join(__dirname, "login.html"), "utf8");
const COOKIE = "__Host-vp";
const SESSION_MS = 12 * 60 * 60 * 1000;
const WINDOW_MS = 15 * 60 * 1000;
const sessions = new Map(); // token -> expiry (a restart logs everyone out)
const failures = new Map(); // ip -> { count, until }
let allFailures = { count: 0, until: 0 };

const digest = (v) => crypto.createHash("sha256").update(v).digest();
const same = (a, b) => crypto.timingSafeEqual(digest(a), digest(b));

function send(res, status, body, headers = {}) {
  res.writeHead(status, {
    "Content-Type": "text/html; charset=utf-8",
    "Cache-Control": "no-store",
    "Content-Security-Policy": "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
    "Strict-Transport-Security": "max-age=31536000",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "same-origin",
    ...headers,
  });
  res.end(body);
}

const redirect = (res, to, headers = {}) => send(res, 303, "", { Location: to, ...headers });
const loginPage = (res, status, error) =>
  send(res, status, LOGIN.replace("{{ERROR}}", error).replace("{{SHAKE}}", error ? " shake" : ""));
const cookie = (value, seconds) => `${COOKIE}=${value}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${seconds}`;

function token(req) {
  const match = (req.headers.cookie || "").match(new RegExp(`(?:^|; )${COOKIE}=([a-f0-9]{64})`));
  return match && match[1];
}

function loggedIn(req) {
  const t = token(req);
  if (!t || !sessions.has(t)) return false;
  if (sessions.get(t) < Date.now()) {
    sessions.delete(t);
    return false;
  }
  return true;
}

// block cross-site form posts
function sameOrigin(req) {
  const origin = req.headers.origin;
  if (!origin || origin === "null") return req.headers["sec-fetch-site"] !== "cross-site";
  try {
    return new URL(origin).host === req.headers.host;
  } catch {
    return false;
  }
}

function login(req, res) {
  const ip = String(req.headers["cf-connecting-ip"] || req.headers["x-forwarded-for"] || req.socket.remoteAddress).split(",")[0].trim();
  const now = Date.now();
  if (allFailures.until < now) {
    allFailures = { count: 0, until: now + WINDOW_MS };
    failures.clear();
  }
  const mine = failures.get(ip) || { count: 0, until: now + WINDOW_MS };
  if ((mine.count >= 5 && mine.until > now) || allFailures.count >= 100) {
    return loginPage(res, 429, "Too many tries. Wait 15 minutes.");
  }

  let body = "";
  req.on("data", (chunk) => {
    body += chunk;
    if (body.length > 4096) req.destroy();
  });
  req.on("end", () => {
    const form = new URLSearchParams(body);
    const userOk = same(form.get("user") || "", OWNER_USER);
    const passOk = same(form.get("password") || "", OWNER_PASSWORD);
    if (userOk && passOk) {
      failures.delete(ip);
      const t = crypto.randomBytes(32).toString("hex");
      sessions.set(t, Date.now() + SESSION_MS);
      return redirect(res, "/", { "Set-Cookie": cookie(t, SESSION_MS / 1000) });
    }
    const entry = mine.until > now ? mine : { count: 0, until: now + WINDOW_MS };
    entry.count++;
    allFailures.count++;
    failures.set(ip, entry);
    setTimeout(() => loginPage(res, 401, "Wrong username or password."), 800);
  });
}

http.createServer((req, res) => {
  const url = req.url.split("?")[0];
  if (req.method === "GET" && url === "/") {
    return loggedIn(req) ? send(res, 200, APP) : loginPage(res, 200, "");
  }
  if (req.method === "POST" && sameOrigin(req)) {
    if (url === "/login") return login(req, res);
    if (url === "/logout") {
      sessions.delete(token(req));
      return redirect(res, "/", { "Set-Cookie": cookie("", 0) });
    }
  }
  send(res, 404, "Not found");
}).listen(process.env.PORT || 3000, () => console.log("VulnPiano running"));
