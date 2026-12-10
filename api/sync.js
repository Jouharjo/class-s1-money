/**
 * Vercel Serverless Function: /api/sync.js
 * Protects your Google Sheets ledger & AI proxy with server-verified login
 * (Teacher + Class Leader PINs/Passwords) via Vercel Environment Variables.
 *
 * Required Vercel Environment Variable:
 *   GOOGLE_SHEETS_URL = https://script.google.com/macros/s/.../exec
 *
 * Login Lock Environment Variables (Recommended):
 *   TEACHER_PIN       = your private password or PIN (e.g. s1teacher#2026)
 *   LEADER_PIN        = separate password or PIN for your Class Leader (optional)
 *
 * Optional AI Environment Variables:
 *   GEMINI_API_KEY     = your Google AI Studio key  (OR)
 *   OPENROUTER_API_KEY = your OpenRouter key
 *   AI_PROVIDER        = gemini | openrouter
 *   AI_MODEL           = gemini-4-hydrogen
 */

const crypto = require('crypto');

function parseBody(req) {
  if (!req.body) return {};
  if (typeof req.body === 'object') return req.body;
  try {
    return JSON.parse(req.body);
  } catch (e) {
    return {};
  }
}

function getAuthConfig() {
  const teacherPin = (process.env.TEACHER_PIN || process.env.APP_PASSWORD || '').trim();
  const leaderPin = (process.env.LEADER_PIN || '').trim();
  const sheetsUrl = (process.env.GOOGLE_SHEETS_URL || '').trim();
  const authRequired = Boolean(teacherPin || leaderPin);
  // Changing TEACHER_PIN or LEADER_PIN automatically invalidates old tokens
  const signingSecret = crypto
    .createHash('sha256')
    .update(`${teacherPin}|${leaderPin}|${sheetsUrl}|class_s1_v1`)
    .digest('hex');
  return { teacherPin, leaderPin, authRequired, signingSecret };
}

function safeEqual(a, b) {
  const bufA = Buffer.from(String(a || ''), 'utf8');
  const bufB = Buffer.from(String(b || ''), 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function createToken(role, signingSecret) {
  const exp = Date.now() + 30 * 24 * 60 * 60 * 1000; // 30 days
  const payload = Buffer.from(JSON.stringify({ role, exp })).toString('base64url');
  const sig = crypto.createHmac('sha256', signingSecret).update(payload).digest('base64url');
  return `${payload}.${sig}`;
}

function verifyToken(token, signingSecret) {
  if (!token || typeof token !== 'string' || !token.includes('.')) return null;
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [payload, sig] = parts;
  const expectedSig = crypto.createHmac('sha256', signingSecret).update(payload).digest('base64url');
  if (!safeEqual(sig, expectedSig)) return null;
  try {
    const data = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    if (!data || !data.role || !data.exp || Date.now() > data.exp) return null;
    return data;
  } catch (e) {
    return null;
  }
}

function getRequestToken(req) {
  const authHeader = (req.headers && (req.headers.authorization || req.headers.Authorization)) || '';
  if (authHeader.startsWith('Bearer ')) return authHeader.slice(7).trim();
  return (req.headers && (req.headers['x-auth-token'] || req.headers['X-Auth-Token'])) || '';
}

async function handleAiProxy(body) {
  const geminiKey = (process.env.GEMINI_API_KEY || '').trim();
  const openrouterKey = (process.env.OPENROUTER_API_KEY || '').trim();
  const genericKey = (process.env.AI_API_KEY || '').trim();

  let provider = (process.env.AI_PROVIDER || '').trim().toLowerCase();
  if (!provider) {
    provider = (!geminiKey && openrouterKey) ? 'openrouter' : 'gemini';
  }

  const apiKey = provider === 'openrouter'
    ? (openrouterKey || genericKey)
    : (geminiKey || genericKey);

  if (!apiKey) {
    throw new Error('Server AI key not configured in Vercel Environment Variables.');
  }

  const { systemPrompt = '', userText = '', imageBase64 = null, imageMime = 'image/jpeg', history = [], jsonMode = false } = body;

  if (provider === 'gemini') {
    const model = (process.env.AI_MODEL || 'gemini-4-hydrogen').trim();
    const url = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}:generateContent?key=${encodeURIComponent(apiKey)}`;

    const contents = [];
    (history || []).forEach(m => {
      contents.push({
        role: m.role === 'user' ? 'user' : 'model',
        parts: [{ text: String(m.text || '') }]
      });
    });

    const userParts = [{ text: String(userText || '') }];
    if (imageBase64) {
      userParts.push({ inline_data: { mime_type: imageMime || 'image/jpeg', data: imageBase64 } });
    }
    contents.push({ role: 'user', parts: userParts });

    const payload = {
      system_instruction: { parts: [{ text: String(systemPrompt || '') }] },
      contents,
      generationConfig: { temperature: jsonMode ? 0.1 : 0.4 }
    };
    if (jsonMode) payload.generationConfig.responseMimeType = 'application/json';

    const r = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    });
    const data = await r.json();
    if (!r.ok) throw new Error(data?.error?.message || ('Gemini API error ' + r.status));
    const text = data?.candidates?.[0]?.content?.parts?.map(p => p.text || '').join('') || '';
    if (!text) throw new Error('Empty response from Gemini');
    return text;
  } else {
    const model = (process.env.AI_MODEL || 'google/gemini-3.5-flash-lite').trim();
    const messages = [{ role: 'system', content: String(systemPrompt || '') }];
    (history || []).forEach(m => {
      messages.push({ role: m.role === 'user' ? 'user' : 'assistant', content: String(m.text || '') });
    });

    if (imageBase64) {
      messages.push({
        role: 'user',
        content: [
          { type: 'text', text: String(userText || '') },
          { type: 'image_url', image_url: { url: `data:${imageMime || 'image/jpeg'};base64,${imageBase64}` } }
        ]
      });
    } else {
      messages.push({ role: 'user', content: String(userText || '') });
    }

    const r = await fetch('https://openrouter.ai/api/v1/chat/completions', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': 'Bearer ' + apiKey,
        'X-Title': 'Class S1 Pocket Money'
      },
      body: JSON.stringify({ model, messages, temperature: jsonMode ? 0.1 : 0.4 })
    });
    const data = await r.json();
    if (!r.ok) throw new Error(data?.error?.message || ('OpenRouter error ' + r.status));
    const text = data?.choices?.[0]?.message?.content || '';
    if (!text) throw new Error('Empty response from OpenRouter');
    return text;
  }
}

module.exports = async function handler(req, res) {
  res.setHeader('Cache-Control', 'no-store, max-age=0');

  const sheetsUrl = (process.env.GOOGLE_SHEETS_URL || '').trim();
  const hasAiKey = Boolean(
    (process.env.AI_API_KEY || '').trim() ||
    (process.env.GEMINI_API_KEY || '').trim() ||
    (process.env.OPENROUTER_API_KEY || '').trim()
  );
  const auth = getAuthConfig();
  const reqToken = getRequestToken(req);
  const session = auth.authRequired ? verifyToken(reqToken, auth.signingSecret) : { role: 'Open' };

  try {
    if (req.method === 'GET') {
      const action = (req.query && req.query.action) ? String(req.query.action) : 'pull';

      if (action === 'status') {
        const aiProvider = (process.env.AI_PROVIDER || '').trim().toLowerCase() ||
          (!(process.env.GEMINI_API_KEY || '').trim() && (process.env.OPENROUTER_API_KEY || '').trim() ? 'openrouter' : 'gemini');
        return res.status(200).json({
          ok: true,
          configured: Boolean(sheetsUrl),
          aiConfigured: hasAiKey,
          aiProvider,
          aiModel: (process.env.AI_MODEL || '').trim(),
          authRequired: auth.authRequired,
          authenticated: Boolean(session),
          role: session ? session.role : null
        });
      }

      if (auth.authRequired && !session) {
        return res.status(401).json({ ok: false, error: 'Unauthorized. Please log in.' });
      }

      if (action === 'pull') {
        if (!sheetsUrl) {
          return res.status(500).json({ ok: false, error: 'GOOGLE_SHEETS_URL is not set in Vercel Environment Variables.' });
        }
        const target = sheetsUrl + (sheetsUrl.includes('?') ? '&' : '?') + 'action=pull';
        const r = await fetch(target, { method: 'GET', redirect: 'follow' });
        const rawText = await r.text();
        try {
          const data = JSON.parse(rawText);
          return res.status(200).json(data);
        } catch (e) {
          return res.status(502).json({ ok: false, error: 'Invalid JSON returned by Google Apps Script. Check deployment access (Anyone).' });
        }
      }

      return res.status(400).json({ ok: false, error: 'Unsupported GET action' });
    }

    if (req.method === 'POST') {
      const body = parseBody(req);

      if (body.action === 'login') {
        if (!auth.authRequired) {
          return res.status(200).json({ ok: true, token: '', role: 'Open', authRequired: false });
        }
        const inputPin = String(body.password || '').trim();
        let matchedRole = null;
        if (auth.teacherPin && safeEqual(inputPin, auth.teacherPin)) {
          matchedRole = 'Teacher';
        } else if (auth.leaderPin && safeEqual(inputPin, auth.leaderPin)) {
          matchedRole = 'Class Leader';
        }
        if (!matchedRole) {
          return res.status(401).json({ ok: false, error: 'Incorrect PIN or Password' });
        }
        const token = createToken(matchedRole, auth.signingSecret);
        return res.status(200).json({ ok: true, token, role: matchedRole, authRequired: true });
      }

      if (auth.authRequired && !session) {
        return res.status(401).json({ ok: false, error: 'Session expired. Please log in again.' });
      }

      if (body.action === 'ai') {
        const text = await handleAiProxy(body);
        return res.status(200).json({ ok: true, text });
      }

      if (body.action === 'push') {
        if (!sheetsUrl) {
          return res.status(500).json({ ok: false, error: 'GOOGLE_SHEETS_URL is not set in Vercel Environment Variables.' });
        }
        const r = await fetch(sheetsUrl, {
          method: 'POST',
          headers: { 'Content-Type': 'text/plain;charset=utf-8' },
          body: JSON.stringify(body),
          redirect: 'follow'
        });
        const rawText = await r.text();
        try {
          const data = JSON.parse(rawText);
          return res.status(r.ok ? 200 : 502).json(data);
        } catch (e) {
          if (r.ok) return res.status(200).json({ ok: true });
          return res.status(502).json({ ok: false, error: 'Google Apps Script push failed (' + r.status + ')' });
        }
      }

      return res.status(400).json({ ok: false, error: 'Unsupported POST action' });
    }

    res.setHeader('Allow', 'GET, POST');
    return res.status(405).json({ ok: false, error: 'Method not allowed' });
  } catch (err) {
    return res.status(500).json({ ok: false, error: String(err && err.message ? err.message : err) });
  }
};
