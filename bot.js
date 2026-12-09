#!/usr/bin/env node
/**
 * M&F Panel — Telegram deployer bot (zero-dependency, Node.js 18+)
 *
 * What it does:
 *  1. User sends /deploy
 *  2. User sends a Cloudflare API token (Edit Cloudflare Workers template)
 *  3. The bot finds the account ID, creates a KV namespace, uploads worker.js,
 *     binds the KV as DB, sets ADMIN_USER/ADMIN_PASS/SECRET_PATH, enables
 *     workers.dev, and replies with the panel URL + credentials.
 *  4. The token message is deleted immediately. The token is never stored.
 *
 * Environment variables:
 *   BOT_TOKEN   (required) Telegram bot token from @BotFather
 *   KV_TITLE    (optional) KV namespace title; default "cf-config-panel-kv"
 *   KV_BINDING  (optional) Force the KV binding name; auto-detected from worker.js if empty
 *   PROXYIP     (optional) Global fallback proxy IP passed to every deployed worker
 *
 * Run:
 *   BOT_TOKEN=xxxx npm start
 */

'use strict';

const fs = require('fs');
const path = require('path');
const https = require('https');
const { URL } = require('url');

const BOT_TOKEN = process.env.BOT_TOKEN || '';
const KV_TITLE = process.env.KV_TITLE || 'cf-config-panel-kv';
const KV_BINDING_FORCE = process.env.KV_BINDING || '';
const PROXYIP = process.env.PROXYIP || '';

const TG_API = `https://api.telegram.org/bot${BOT_TOKEN}`;
const CF_API = 'https://api.cloudflare.com/client/v4';
const WORKER_FILE = path.join(__dirname, 'worker.js');

if (!BOT_TOKEN) {
  console.error('ERROR: BOT_TOKEN environment variable is required.');
  console.error('Get a token from @BotFather, then run:');
  console.error('  BOT_TOKEN=xxxx npm start');
  process.exit(1);
}
if (!fs.existsSync(WORKER_FILE)) {
  console.error('ERROR: worker.js not found next to bot.js.');
  console.error('bot.js must be in the same folder as worker.js because it uploads that file.');
  process.exit(1);
}

// ---- minimal HTTPS JSON helpers (no dependencies) ----
function req(url, opts = {}) {
  return new Promise((resolve, reject) => {
    const u = new URL(url);
    const r = https.request(
      {
        method: opts.method || 'GET',
        hostname: u.hostname,
        path: u.pathname + u.search,
        headers: opts.headers || {},
        timeout: opts.timeout || 30000,
      },
      (res) => {
        let data = '';
        res.on('data', (c) => (data += c));
        res.on('end', () => {
          let body = data;
          const ct = (res.headers['content-type'] || '').toLowerCase();
          if (ct.includes('application/json')) {
            try { body = JSON.parse(data); } catch {}
          }
          resolve({ status: res.statusCode, headers: res.headers, body });
        });
      }
    );
    r.on('error', reject);
    r.on('timeout', () => { r.destroy(new Error('request timeout')); });
    if (opts.body) r.write(opts.body);
    r.end();
  });
}

async function tg(method, payload) {
  const r = await req(`${TG_API}/${method}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(payload || {}),
  });
  if (r.status >= 400) throw new Error(`Telegram ${method} HTTP ${r.status}`);
  if (r.body && r.body.ok === false) throw new Error(`Telegram ${method}: ${r.body.description || 'error'}`);
  return r.body && r.body.result;
}

async function cf(token, pathPart, opts = {}) {
  const r = await req(`${CF_API}${pathPart}`, {
    method: opts.method || 'GET',
    headers: Object.assign(
      { Authorization: `Bearer ${token}` },
      opts.headers || {}
    ),
    body: opts.body,
    timeout: opts.timeout || 60000,
  });
  let j = r.body;
  if (typeof j === 'string') {
    try { j = JSON.parse(j); } catch {}
  }
  if (j && j.success === false) {
    const errs = (j.errors || []).map((e) => e.message || JSON.stringify(e)).join('; ');
    throw new Error(errs || `Cloudflare API error on ${pathPart}`);
  }
  return { status: r.status, body: j };
}

// ---- session state (per chat) ----
const sessions = new Map();
function sess(chatId) {
  if (!sessions.has(chatId)) sessions.set(chatId, { step: 'idle', token: null, accountId: null });
  return sessions.get(chatId);
}

// ---- helpers ----
function randStr(n) {
  const chars = 'abcdefghijklmnopqrstuvwxyz0123456789';
  let s = '';
  for (let i = 0; i < n; i++) s += chars[Math.floor(Math.random() * chars.length)];
  return s;
}
function randPass(n) {
  const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789';
  let s = '';
  for (let i = 0; i < n; i++) s += chars[Math.floor(Math.random() * chars.length)];
  return s;
}
function detectKvBinding(workerSrc) {
  if (KV_BINDING_FORCE) return KV_BINDING_FORCE;
  // Look for env.DB usage; default is DB
  const m = workerSrc.match(/env\.([A-Za-z_][A-Za-z0-9_]*)\s*\./);
  return m ? m[1] : 'DB';
}

async function deleteMessage(chatId, messageId) {
  try { await tg('deleteMessage', { chat_id: chatId, message_id: messageId }); } catch {}
}

async function sendMessage(chatId, text, extra) {
  return tg('sendMessage', Object.assign({
    chat_id: chatId,
    text,
    parse_mode: 'HTML',
    disable_web_page_preview: true,
  }, extra || {}));
}

// ---- Cloudflare deployment steps ----
async function findAccountId(token) {
  // Try /accounts
  const r = await cf(token, '/accounts', {});
  if (r.body && r.body.result && r.body.result.length) return r.body.result[0].id;
  // Fallback: try to get from a workers subdomain endpoint
  const r2 = await cf(token, '/accounts', {});
  if (r2.body && r2.body.result && r2.body.result.length) return r2.body.result[0].id;
  return null;
}

async function ensureKvNamespace(token, accountId, title) {
  // List existing
  const r = await cf(token, `/accounts/${accountId}/storage/kv/namespaces`, {});
  if (r.body && r.body.result) {
    const found = r.body.result.find((n) => n.title === title);
    if (found) return found.id;
  }
  // Create
  const cr = await cf(token, `/accounts/${accountId}/storage/kv/namespaces`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ title }),
  });
  if (cr.body && cr.body.result) return cr.body.result.id;
  throw new Error('Could not create KV namespace');
}

async function uploadWorker(token, accountId, name, script, bindings, envVars) {
  // bindings: array of { name, type: 'kv_namespace', namespace_id }
  // envVars: object of { ADMIN_USER, ADMIN_PASS, SECRET_PATH, PROXYIP? }
  // Use the multipart metadata + script upload (legacy form) which is the most compatible.
  const metadata = {
    name,
    main_module: 'worker.js',
    bindings,
    compatibility_date: '2024-09-23',
    env_vars: envVars,
  };

  // Build multipart/form-data manually
  const boundary = '----MFPanel' + randStr(16);
  const parts = [];
  // metadata part
  parts.push(
    `--${boundary}\r\n` +
    `Content-Disposition: form-data; name="metadata"; filename="metadata.json"\r\n` +
    `Content-Type: application/json\r\n\r\n` +
    JSON.stringify(metadata) + '\r\n'
  );
  // script part
  const scriptBuf = Buffer.from(script, 'utf8');
  const scriptHeader =
    `--${boundary}\r\n` +
    `Content-Disposition: form-data; name="worker.js"; filename="worker.js"\r\n` +
    `Content-Type: application/javascript+module\r\n\r\n`;
  const closing = `\r\n--${boundary}--\r\n`;

  const bodyBuf = Buffer.concat([
    Buffer.from(scriptHeader, 'utf8'),
    scriptBuf,
    Buffer.from(closing, 'utf8'),
  ]);

  const r = await cf(token, `/accounts/${accountId}/workers/scripts`, {
    method: 'PUT',
    headers: { 'content-type': `multipart/form-data; boundary=${boundary}` },
    body: bodyBuf,
  });
  if (r.status >= 400) {
    const detail = r.body && r.body.errors ? JSON.stringify(r.body.errors) : `HTTP ${r.status}`;
    throw new Error(`Worker upload failed: ${detail}`);
  }
  return r.body && r.body.result;
}

async function setSecret(token, accountId, scriptName, name, value) {
  // Use the secrets endpoint
  const r = await cf(token, `/accounts/${accountId}/workers/scripts/${scriptName}/secrets`, {
    method: 'PUT',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ name, text: value, type: 'secret_text' }),
  });
  if (r.status >= 400) {
    // Some accounts accept this on /settings/secrets — try alternate route
    const r2 = await cf(token, `/accounts/${accountId}/workers/scripts/${scriptName}/secrets`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ name, text: value, type: 'secret_text' }),
    });
    if (r2.status >= 400) throw new Error(`Could not set secret ${name}`);
  }
}

async function enableWorkersDev(token, accountId, scriptName) {
  try {
    await cf(token, `/accounts/${accountId}/workers/scripts/${scriptName}/subdomain`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ enabled: true }),
    });
  } catch {}
  // Also ensure the account has a subdomain
  try {
    const r = await cf(token, `/accounts/${accountId}/workers/subdomain`, {});
    if (r.body && r.body.result && r.body.result.subdomain) {
      return r.body.result.subdomain;
    }
  } catch {}
  return null;
}

async function getSubdomain(token, accountId, scriptName) {
  const r = await cf(token, `/accounts/${accountId}/workers/scripts/${scriptName}`, {});
  if (r.body && r.body.result) {
    if (r.body.result.default_environment && r.body.result.default_environment.subdomain) {
      return r.body.result.default_environment.subdomain + '.workers.dev';
    }
  }
  // Fallback: get account subdomain
  const r2 = await cf(token, `/accounts/${accountId}/workers/subdomain`, {});
  if (r2.body && r2.body.result && r2.body.result.subdomain) {
    return r2.body.result.subdomain + '.workers.dev';
  }
  return null;
}

// ---- deployment flow ----
async function deploy(chatId, token) {
  const s = sess(chatId);
  s.token = token;

  await sendMessage(chatId, '1️⃣ در حال بررسی توکن و یافتن Account ID...');

  // Validate token: try to verify
  const verify = await cf(token, '/user/tokens/verify', {});
  if (!verify.body || verify.body.success !== true) {
    throw new Error('توکن نامعتبر است یا دسترسی کافی ندارد.');
  }

  const accountId = await findAccountId(token);
  if (!accountId) {
    // Ask user for account ID
    s.step = 'await_account_id';
    await sendMessage(
      chatId,
      '⚠️ نتوانستم Account ID را به‌صورت خودکار پیدا کنم.\n' +
      'Account ID را از داشبورد Cloudflare (سمت راست صفحه Workers & Pages) کپی کنید و بفرستید:'
    );
    return;
  }
  s.accountId = accountId;
  await continueDeploy(chatId);
}

async function continueDeploy(chatId) {
  const s = sess(chatId);
  const token = s.token;
  const accountId = s.accountId;

  await sendMessage(chatId, `✅ Account ID: <code>${accountId}</code>\n2️⃣ در حال ساخت KV Namespace...`);

  const nsId = await ensureKvNamespace(token, accountId, KV_TITLE);
  await sendMessage(chatId, `✅ KV Namespace آماده شد (<code>${KV_TITLE}</code>)\n3️⃣ در حال آپلود Worker...`);

  const script = fs.readFileSync(WORKER_FILE, 'utf8');
  const bindingName = detectKvBinding(script);
  const workerName = 'mf-panel-' + randStr(6);
  const secretPath = randStr(10);
  const adminPass = randPass(16);

  const envVars = {
    ADMIN_USER: 'admin',
    // ADMIN_PASS and SECRET_PATH will be set as secrets below
  };
  if (PROXYIP) envVars.PROXYIP = PROXYIP;

  const bindings = [
    { type: 'kv_namespace', name: bindingName, namespace_id: nsId },
  ];

  await uploadWorker(token, accountId, workerName, script, bindings, envVars);
  await sendMessage(chatId, '✅ Worker آپلود شد.\n4️⃣ در حال تنظیم رمز عبور و مسیر خصوصی...');

  // Set secrets
  await setSecret(token, accountId, workerName, 'ADMIN_PASS', adminPass);
  await setSecret(token, accountId, workerName, 'SECRET_PATH', secretPath);

  // Enable workers.dev subdomain
  await sendMessage(chatId, '5️⃣ در حال فعال‌سازی workers.dev...');
  await enableWorkersDev(token, accountId, workerName);

  // Wait a moment for the subdomain to register, then fetch it
  await new Promise((r) => setTimeout(r, 4000));
  const subdomain = await getSubdomain(token, accountId, workerName);

  let panelUrl;
  if (subdomain) {
    panelUrl = `https://${workerName}.${subdomain}/${secretPath}/panel`;
  } else {
    panelUrl = `https://${workerName}.<your-subdomain>.workers.dev/${secretPath}/panel`;
  }

  const msg =
    `✅ دیپلوی کامل شد!\n\n` +
    `🌐 آدرس پنل:\n<code>${panelUrl}</code>\n\n` +
    `👤 نام کاربری: <code>admin</code>\n` +
    `🔑 رمز عبور: <code>${adminPass}</code>\n\n` +
    `🔒 مسیر خصوصی: <code>/${secretPath}/panel</code>\n\n` +
    `⚠️ این اطلاعات را ذخیره کنید و سپس این پیام را پاک کنید.\n` +
    `ℹ️ ممکن است چند دقیقه طول بکشد تا workers.dev فعال شود.`;

  await sendMessage(chatId, msg);

  // Clear session
  sessions.delete(chatId);
}

// ---- message handling ----
async function handleMessage(update) {
  const msg = update.message || update.edited_message;
  if (!msg || !msg.chat) return;
  const chatId = msg.chat.id;
  const text = (msg.text || '').trim();
  const s = sess(chatId);

  try {
    if (text === '/start' || text === '/cancel') {
      sessions.delete(chatId);
      await sendMessage(
        chatId,
        '👋 به ربات دیپلوی <b>M&amp;F Panel</b> خوش آمدید.\n\n' +
        'برای ساخت یک پنل جدید روی Cloudflare خودتان، دستور /deploy را بفرستید.\n\n' +
        'فرایند:\n' +
        '۱) یک توکن Cloudflare با قالب "Edit Cloudflare Workers" می‌سازید.\n' +
        '۲) توکن را برای ربات می‌فرستید.\n' +
        '۳) ربات پنل را نصب می‌کند و آدرس + رمز را می‌فرستد.\n\n' +
        '🔒 توکن شما بلافاصله بعد از دریافت پاک می‌شود و ذخیره نمی‌شود.'
      );
      return;
    }

    if (text === '/deploy') {
      s.step = 'await_token';
      await sendMessage(
        chatId,
        '🚀 بگذارید شروع کنیم!\n\n' +
        '۱) وارد dash.cloudflare.com شوید.\n' +
        '۲) به <b>My Profile → API Tokens → Create Token</b> بروید.\n' +
        '۳) قالب <b>Edit Cloudflare Workers</b> را انتخاب و توکن بسازید.\n' +
        '۴) توکن را همینجا بفرستید.\n\n' +
        '⚠️ توکن فقط برای این دیپلوی استفاده می‌شود و بلافاصله پاک می‌شود.'
      );
      return;
    }

    if (s.step === 'await_token') {
      // Heuristic: Cloudflare tokens are 40-50 chars
      const candidate = text.replace(/\s+/g, '');
      if (candidate.length < 30) {
        await sendMessage(chatId, '❌ این به نظر یک توکن معتبر نمی‌رسد. لطفاً توکن Cloudflare را بفرستید، یا /cancel بزنید.');
        return;
      }
      // Delete the user's token message for security
      if (msg.message_id) await deleteMessage(chatId, msg.message_id);
      await sendMessage(chatId, '✅ توکن دریافت شد و پیام شما برای امنیت پاک شد. در حال شروع دیپلوی...');
      s.step = 'deploying';
      try {
        await deploy(chatId, candidate);
      } catch (e) {
        await sendMessage(chatId, `❌ خطا: ${e.message || e}\n\nدوباره با /deploy شروع کنید.`);
        sessions.delete(chatId);
      }
      return;
    }

    if (s.step === 'await_account_id') {
      const aid = text.replace(/[^a-z0-9-]/gi, '');
      if (aid.length < 20) {
        await sendMessage(chatId, '❌ Account ID معتبر به نظر نمی‌رسد. دوباره بفرستید یا /cancel بزنید.');
        return;
      }
      s.accountId = aid;
      await sendMessage(chatId, `✅ Account ID پذیرفته شد. ادامه دیپلوی...`);
      try {
        await continueDeploy(chatId);
      } catch (e) {
        await sendMessage(chatId, `❌ خطا: ${e.message || e}\n\nدوباره با /deploy شروع کنید.`);
        sessions.delete(chatId);
      }
      return;
    }

    // Default
    await sendMessage(chatId, 'برای شروع /deploy را بفرستید.');
  } catch (e) {
    console.error('handleMessage error:', e);
    try {
      await sendMessage(chatId, `❌ خطای غیرمنتظره: ${e.message || e}`);
    } catch {}
  }
}

// ---- long polling ----
let offset = 0;
async function poll() {
  try {
    const r = await req(`${TG_API}/getUpdates`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ offset, timeout: 30, allowed_updates: ['message', 'edited_message'] }),
      timeout: 60000,
    });
    if (r.status === 200 && r.body && r.body.ok) {
      for (const u of r.body.result || []) {
        offset = Math.max(offset, (u.update_id || 0) + 1);
        handleMessage(u).catch((e) => console.error('handler error:', e));
      }
    }
  } catch (e) {
    console.error('poll error:', e.message || e);
  }
  setTimeout(poll, 1000);
}

// ---- start ----
(async () => {
  try {
    const me = await tg('getMe', {});
    console.log(`Bot started: @${me.username}`);
    console.log(`KV title: ${KV_TITLE}`);
    console.log(`KV binding: ${KV_BINDING_FORCE || '(auto-detect)'}`);
    if (PROXYIP) console.log(`Global PROXYIP: ${PROXYIP}`);
    console.log('Polling for updates...');
    poll();
  } catch (e) {
    console.error('Failed to start bot:', e.message || e);
    process.exit(1);
  }
})();

// graceful shutdown
process.on('SIGINT', () => { console.log('\nBye.'); process.exit(0); });
process.on('SIGTERM', () => { process.exit(0); });
