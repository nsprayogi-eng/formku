import { Hono } from 'hono';

const app = new Hono();

function sanitizeSlug(raw) {
  return String(raw || '')
    .toLowerCase()
    .trim()
    .replace(/[^a-z0-9-]+/g, '-')
    .replace(/^-+|-+$/g, '') || ('form-' + Date.now().toString(36));
}

function normalizeWaNumber(raw) {
  let digits = String(raw || '').replace(/[^0-9]/g, '');
  if (!digits) return '';
  if (digits.startsWith('0')) digits = '62' + digits.slice(1);
  else if (digits.startsWith('8')) digits = '62' + digits;
  return digits;
}

function formatWibDateTime(dateObj = new Date()) {
  try {
    return dateObj.toLocaleString('id-ID', {
      timeZone: 'Asia/Jakarta',
      day: '2-digit',
      month: 'short',
      year: 'numeric',
      hour: '2-digit',
      minute: '2-digit'
    }) + ' WIB';
  } catch (e) {
    const wibMs = dateObj.getTime() + 7 * 60 * 60 * 1000;
    return new Date(wibMs).toISOString().replace('T', ' ').slice(0, 16) + ' WIB';
  }
}

function formatWibDateOnly(dateObj = new Date()) {
  try {
    return dateObj.toLocaleDateString('id-ID', {
      timeZone: 'Asia/Jakarta',
      day: 'numeric',
      month: 'short',
      year: 'numeric'
    });
  } catch (e) {
    const wibMs = dateObj.getTime() + 7 * 60 * 60 * 1000;
    return new Date(wibMs).toISOString().slice(0, 10);
  }
}

function isFieldVisibleServer(fld, answers) {
  if (!fld.condition || !fld.condition.fieldId) return true;
  const parentVal = String(answers[fld.condition.fieldId] || '');
  return parentVal === String(fld.condition.value || '');
}

// ---------------------------------------------------------------------------
// SIGNED SESSION TOKEN (HMAC-SHA256 — MASA BERLAKU 24 JAM)
// ---------------------------------------------------------------------------
async function createAdminSessionToken(secretKey) {
  const exp = Date.now() + 24 * 60 * 60 * 1000;
  const payload = String(exp);
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    'raw',
    enc.encode(secretKey),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const sigBuf = await crypto.subtle.sign('HMAC', key, enc.encode(payload));
  const sigHex = Array.from(new Uint8Array(sigBuf)).map(b => b.toString(16).padStart(2, '0')).join('');
  return `${payload}.${sigHex}`;
}

async function verifyAdminSessionToken(token, secretKey) {
  if (!token || !token.includes('.')) return false;
  const [payload, sigHex] = token.split('.');
  const exp = parseInt(payload, 10);
  if (!exp || Date.now() > exp) return false;

  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    'raw',
    enc.encode(secretKey),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const sigBuf = await crypto.subtle.sign('HMAC', key, enc.encode(payload));
  const expectedHex = Array.from(new Uint8Array(sigBuf)).map(b => b.toString(16).padStart(2, '0')).join('');
  return sigHex === expectedHex;
}

async function isAuthorizedAdmin(request, env) {
  const validPin = env.ADMIN_PIN || '987456';
  const authHeader = request.headers.get('Authorization') || '';
  if (authHeader.startsWith('Bearer ')) {
    const token = authHeader.slice(7).trim();
    if (await verifyAdminSessionToken(token, validPin)) return true;
  }
  const providedPin = request.headers.get('X-Admin-Pin') || '';
  return providedPin === validPin;
}

const requireAdmin = async (c, next) => {
  if (!(await isAuthorizedAdmin(c.req.raw, c.env))) {
    return c.json({ ok: false, error: 'Akses ditolak.' }, 401);
  }
  await next();
};

app.onError((err, c) => {
  return c.json({ ok: false, error: err.message || 'Kesalahan server internal.' }, 500);
});

// ---------------------------------------------------------------------------
// A. AUTENTIKASI ADMIN (TERBITKAN SIGNED TOKEN 24 JAM)
// ---------------------------------------------------------------------------
app.post('/api/auth', async (c) => {
  const validPin = c.env.ADMIN_PIN || '987456';
  const providedPin = c.req.header('X-Admin-Pin') || '';
  if (providedPin !== validPin) {
    return c.json({ ok: false, error: 'PIN Admin salah.' }, 401);
  }
  const token = await createAdminSessionToken(validPin);
  return c.json({ ok: true, token, expiresInHours: 24 });
});

app.get('/api/session/check', async (c) => {
  const ok = await isAuthorizedAdmin(c.req.raw, c.env);
  if (!ok) return c.json({ ok: false, error: 'Sesi kedaluwarsa.' }, 401);
  return c.json({ ok: true });
});

// ---------------------------------------------------------------------------
// B. AI FORM GENERATOR (CLOUDFLARE WORKERS AI — STRUCTURED JSON SCHEMA)
// ---------------------------------------------------------------------------
app.post('/api/ai/generate-form', requireAdmin, async (c) => {
  if (!c.env.AI) {
    return c.json({ ok: false, error: 'Binding Workers AI belum aktif di wrangler.toml.' }, 500);
  }

  const body = await c.req.json();
  const promptText = String(body.prompt || '').trim();
  if (!promptText) {
    return c.json({ ok: false, error: 'Tuliskan deskripsi formulir yang ingin dibuat.' }, 400);
  }

  const formSchema = {
    type: 'object',
    properties: {
      title: { type: 'string' },
      description: { type: 'string' },
      quotaLimit: { type: 'integer' },
      preventDuplicateWa: { type: 'boolean' },
      bannerTemplateId: { type: 'string', enum: ['tpl1', 'tpl2', 'tpl3', 'tpl4', 'tpl5', 'tpl6'] },
      fields: {
        type: 'array',
        items: {
          type: 'object',
          properties: {
            label: { type: 'string' },
            type: { type: 'string', enum: ['text', 'textarea', 'number', 'radio', 'select', 'photo', 'signature'] },
            required: { type: 'boolean' },
            options: { type: 'array', items: { type: 'string' } },
            conditionParentIndex: { type: ['integer', 'null'] },
            conditionValue: { type: ['string', 'null'] }
          },
          required: ['label', 'type', 'required', 'options']
        }
      }
    },
    required: ['title', 'description', 'quotaLimit', 'preventDuplicateWa', 'bannerTemplateId', 'fields']
  };

  const systemInstruction = `Kamu adalah arsitek pembuat formulir online profesional berbahasa Indonesia.
Tugasmu: Rancang struktur formulir yang akurat, logis, dan siap pakai berdasarkan permintaan pengguna.

Panduan perancangan:
1. "title": Judul formulir yang singkat, jelas, dan menarik.
2. "description": Petunjuk pengisian yang ramah dan informatif (1-2 kalimat).
3. "fields": Susun 4-10 pertanyaan yang benar-benar relevan dengan topik:
   - Gunakan "text" untuk nama, instansi, domisili, tautan, atau jawaban singkat.
   - Gunakan "textarea" untuk alamat lengkap, alasan, saran, atau uraian panjang.
   - Gunakan "number" untuk Nomor WhatsApp, usia, jumlah, atau angka.
   - Gunakan "radio" untuk pilihan singkat (2-4 opsi, misal Ya/Tidak atau kategori).
   - Gunakan "select" untuk daftar pilihan yang lebih banyak (4-8 opsi, misal divisi/paket).
   - Gunakan "photo" jika butuh unggah foto/KTP/bukti bayar/produk.
   - Gunakan "signature" jika butuh persetujuan resmi, kontrak, perjanjian, atau tanda tangan.
   - Jika formulir bersifat pendaftaran/pemesanan/RSVP/kontak, sertakan kolom "Nama Lengkap" ("text") dan "Nomor WhatsApp Aktif" ("number") di awal dan set "preventDuplicateWa": true. Jika survei anonim/kuis tanpa kontak, tidak perlu memaksa kolom WA dan set "preventDuplicateWa": false.
   - Jika ada pertanyaan lanjutan yang hanya muncul untuk jawaban tertentu (conditional logic), isi "conditionParentIndex" dengan indeks (mulai dari 0) pertanyaan "radio"/"select" sebelumnya dan "conditionValue" dengan nilai opsi persisnya. Jika selalu tampil, isi null.
4. "quotaLimit": Isi angka kuota jika disebut pengguna, jika tidak isi 0.
5. "bannerTemplateId": Pilih yang paling sesuai tema:
   - "tpl1": Umum & Kreatif
   - "tpl2": Acara Eksklusif / Konser / RSVP
   - "tpl3": Komunitas / Sosial / Bazar
   - "tpl4": Festival / Audisi / Hiburan
   - "tpl5": Bisnis / Survei / Profesional
   - "tpl6": Teknologi / Modern`;

  const messages = [
    { role: 'system', content: systemInstruction },
    { role: 'user', content: promptText }
  ];

  let parsed = null;
  try {
    const aiRes = await c.env.AI.run('@cf/meta/llama-3.3-70b-instruct-fp8-fast', {
      messages,
      response_format: { type: 'json_schema', json_schema: formSchema },
      max_tokens: 2200,
      temperature: 0.2
    });
    if (aiRes && typeof aiRes.response === 'object' && aiRes.response !== null) {
      parsed = aiRes.response;
    } else if (aiRes && typeof aiRes.response === 'string') {
      const m = aiRes.response.match(/\{[\s\S]*\}/);
      if (m) parsed = JSON.parse(m[0]);
    }
  } catch (primaryErr) {
    // Fallback ke model sekunder jika model utama gagal
  }

  if (!parsed) {
    const fallbackRes = await c.env.AI.run('@cf/zai-org/glm-4.7-flash', {
      messages,
      response_format: { type: 'json_object' },
      max_tokens: 2200,
      temperature: 0.2
    });
    if (fallbackRes && typeof fallbackRes.response === 'object' && fallbackRes.response !== null) {
      parsed = fallbackRes.response;
    } else if (fallbackRes && typeof fallbackRes.response === 'string') {
      const m = fallbackRes.response.match(/\{[\s\S]*\}/);
      if (m) parsed = JSON.parse(m[0]);
    }
  }

  if (!parsed || !Array.isArray(parsed.fields)) {
    return c.json({ ok: false, error: 'AI gagal menyusun format formulir, coba ulangi dengan kalimat lebih jelas.' }, 500);
  }

  const allowedTypes = ['text', 'textarea', 'number', 'radio', 'select', 'photo', 'signature'];
  const allowedBanners = ['tpl1', 'tpl2', 'tpl3', 'tpl4', 'tpl5', 'tpl6'];
  const baseTs = Date.now().toString(36);

  const rawFields = parsed.fields;
  const cleanFields = rawFields.map((f, idx) => {
    const safeType = allowedTypes.includes(f.type) ? f.type : 'text';
    const safeOpts = (safeType === 'radio' || safeType === 'select')
      ? (Array.isArray(f.options) && f.options.length ? f.options.map(o => String(o).trim()).filter(Boolean) : ['Pilihan 1', 'Pilihan 2'])
      : [];
    return {
      id: 'fld_' + baseTs + '_' + idx,
      label: String(f.label || `Pertanyaan ${idx + 1}`).trim(),
      type: safeType,
      required: Boolean(f.required),
      options: safeOpts,
      condition: null
    };
  });

  // Terapkan conditional logic jika valid (merujuk ke field radio/select sebelumnya)
  rawFields.forEach((rawF, idx) => {
    const pIdx = rawF.conditionParentIndex;
    const cVal = rawF.conditionValue ? String(rawF.conditionValue).trim() : '';
    if (typeof pIdx === 'number' && pIdx >= 0 && pIdx < idx && cVal) {
      const parent = cleanFields[pIdx];
      if (parent && (parent.type === 'radio' || parent.type === 'select') && parent.options.includes(cVal)) {
        cleanFields[idx].condition = { fieldId: parent.id, value: cVal };
      }
    }
  });

  if (cleanFields.length === 0) {
    cleanFields.push({
      id: 'fld_' + baseTs + '_0',
      label: 'Nama Lengkap',
      type: 'text',
      required: true,
      options: [],
      condition: null
    });
  }

  // Susun template WA otomatis dari maksimal 4 field teks/pilihan pertama yang valid
  const summaryFields = cleanFields.filter(f => f.type !== 'photo' && f.type !== 'signature').slice(0, 4);
  const formTitle = String(parsed.title || 'Formulir Baru AI').trim();
  const waLines = summaryFields.map(f => `${f.label}: {${f.id}}`);
  const waMsg = `Halo Admin, saya telah mengisi *${formTitle}*.\n` + waLines.join('\n');

  const formObject = {
    id: 'form_' + baseTs + Math.random().toString(36).substring(2, 6),
    title: formTitle,
    description: String(parsed.description || 'Silakan lengkapi formulir di bawah ini.').trim(),
    slug: sanitizeSlug(formTitle) + '-' + Math.floor(100 + Math.random() * 900),
    banner: {
      mode: 'template',
      templateId: allowedBanners.includes(parsed.bannerTemplateId) ? parsed.bannerTemplateId : 'tpl1',
      imageUrl: ''
    },
    quotaLimit: Math.max(0, parseInt(parsed.quotaLimit, 10) || 0),
    preventDuplicateWa: Boolean(parsed.preventDuplicateWa),
    waPhone: '',
    waTemplate: waMsg,
    fields: cleanFields,
    createdAt: formatWibDateOnly(),
    responseCount: 0
  };

  return c.json({ ok: true, form: formObject });
});

// ---------------------------------------------------------------------------
// B1b. AI BANNER IMAGE GENERATOR (@cf/black-forest-labs/flux-1-schnell)
// ---------------------------------------------------------------------------
app.post('/api/ai/generate-banner', requireAdmin, async (c) => {
  if (!c.env.AI) {
    return c.json({ ok: false, error: 'Binding Workers AI belum aktif di wrangler.toml.' }, 500);
  }

  const body = await c.req.json();
  const rawPrompt = String(body.prompt || '').trim();
  if (!rawPrompt) {
    return c.json({ ok: false, error: 'Tuliskan deskripsi gambar banner yang diinginkan.' }, 400);
  }

  // Terjemahkan & perkaya prompt ke bahasa Inggris agar hasil visual Flux lebih akurat
  let visualPrompt = `${rawPrompt}, wide web header banner background, modern professional graphic design, high quality, clean composition, no text, no watermark`;
  try {
    const refineRes = await c.env.AI.run('@cf/meta/llama-3.3-70b-instruct-fp8-fast', {
      messages: [
        {
          role: 'system',
          content: 'Convert the user request (possibly in Indonesian) into a concise, vivid English image-generation prompt for a wide website header banner background. Focus on colors, mood, lighting, and visual elements. Always include "no text, no words, no watermark, wide banner background". Reply ONLY with the prompt string.'
        },
        { role: 'user', content: rawPrompt }
      ],
      max_tokens: 160,
      temperature: 0.4
    });
    if (refineRes && typeof refineRes.response === 'string' && refineRes.response.trim()) {
      visualPrompt = refineRes.response.trim().slice(0, 450);
    }
  } catch (e) {
    // Gunakan prompt langsung jika penerjemahan gagal
  }

  const imgRes = await c.env.AI.run('@cf/black-forest-labs/flux-1-schnell', {
    prompt: visualPrompt,
    num_steps: 4
  });

  if (!imgRes || !imgRes.image) {
    return c.json({ ok: false, error: 'AI gagal menghasilkan gambar banner. Silakan coba lagi.' }, 500);
  }

  return c.json({
    ok: true,
    imageUrl: `data:image/jpeg;base64,${imgRes.image}`,
    usedPrompt: visualPrompt
  });
});

// ---------------------------------------------------------------------------
// B2. AI RINGKASAN & ANALISIS DATA PENDAFTAR
// ---------------------------------------------------------------------------
app.post('/api/ai/summarize-responses/:formId', requireAdmin, async (c) => {
  if (!c.env.AI) {
    return c.json({ ok: false, error: 'Binding Workers AI belum aktif di wrangler.toml.' }, 500);
  }

  const formId = c.req.param('formId');
  const formRow = await c.env.DB.prepare('SELECT title, fields_json FROM forms WHERE id = ?')
    .bind(formId)
    .first();
  if (!formRow) return c.json({ ok: false, error: 'Formulir tidak ditemukan.' }, 404);

  const { results: subRows } = await c.env.DB.prepare(
    "SELECT answers_json, submitted_at FROM submissions WHERE form_id = ? AND (deleted_at IS NULL OR deleted_at = '') ORDER BY rowid DESC LIMIT 120"
  ).bind(formId).all();

  if (!subRows || subRows.length === 0) {
    return c.json({ ok: false, error: 'Belum ada data pendaftar untuk dianalisis AI.' }, 400);
  }

  const fields = JSON.parse(formRow.fields_json || '[]');
  const textFields = fields.filter(f => f.type !== 'photo' && f.type !== 'signature');

  const compiledLines = subRows.map((row, idx) => {
    const ans = JSON.parse(row.answers_json || '{}');
    const pairs = textFields.map(f => {
      const val = String(ans[f.id] || '-').trim().slice(0, 180);
      return `${f.label}: ${val}`;
    });
    return `#${idx + 1} (${row.submitted_at}) -> ${pairs.join(' | ')}`;
  });

  let payloadText = compiledLines.join('\n');
  if (payloadText.length > 9500) {
    payloadText = payloadText.slice(0, 9500) + '\n... (sebagian data dipotong untuk batas konteks)';
  }

  const summaryPrompt = `Kamu adalah analis data acara dan bisnis profesional berbahasa Indonesia.
Analisislah data pendaftar formulir "${formRow.title}" berikut (total ${subRows.length} pendaftar yang dianalisis).

Berikan laporan ringkas, tajam, dan terstruktur dengan format:
1. RINGKASAN UMUM: Gambaran singkat profil & antusiasme pendaftar.
2. DISTRIBUSI & TREN PILIHAN: Pola jawaban yang paling banyak dipilih (divisi/kategori/paket/penilaian) beserta perkiraan jumlah/persentasenya.
3. POIN MENONJOL / ASPIRASI PENTING: Rangkuman masukan, keahlian, atau catatan penting dari jawaban isian teks.
4. REKOMENDASI TINDAK LANJUT ADMIN: 2-3 saran langkah praktis untuk panitia/admin berdasarkan data ini.

Gunakan bahasa Indonesia yang jelas, langsung ke inti, dan mudah dibaca.

DATA PENDAFTAR:
${payloadText}`;

  const aiRes = await c.env.AI.run('@cf/zai-org/glm-4.7-flash', {
    messages: [
      { role: 'system', content: 'Kamu adalah asisten analis data formulir yang akurat dan objektif.' },
      { role: 'user', content: summaryPrompt }
    ],
    max_tokens: 1100,
    temperature: 0.25
  });

  const summaryText = (aiRes && aiRes.response) ? String(aiRes.response).trim() : '';
  if (!summaryText) {
    return c.json({ ok: false, error: 'AI gagal menghasilkan ringkasan. Silakan coba lagi.' }, 500);
  }

  return c.json({
    ok: true,
    analyzedCount: subRows.length,
    summary: summaryText
  });
});

// ---------------------------------------------------------------------------
// C. ADMIN: DAFTAR FORMULIR & SIMPAN FORMULIR
// ---------------------------------------------------------------------------
app.get('/api/forms', requireAdmin, async (c) => {
  const { results } = await c.env.DB.prepare(`
    SELECT f.*, (SELECT COUNT(*) FROM submissions s WHERE s.form_id = f.id AND (s.deleted_at IS NULL OR s.deleted_at = '')) as response_count
    FROM forms f
    ORDER BY f.updated_at DESC
  `).all();

  const forms = results.map(row => ({
    id: row.id,
    slug: row.slug,
    title: row.title,
    description: row.description,
    banner: JSON.parse(row.banner_json || '{"mode":"none"}'),
    quotaLimit: row.quota_limit,
    preventDuplicateWa: !!row.prevent_duplicate_wa,
    waPhone: row.wa_phone,
    waTemplate: row.wa_template,
    fields: JSON.parse(row.fields_json || '[]'),
    createdAt: row.created_at,
    responseCount: row.response_count || 0
  }));

  return c.json({ ok: true, forms });
});

app.post('/api/forms', requireAdmin, async (c) => {
  const body = await c.req.json();
  const slug = sanitizeSlug(body.slug || body.title);

  const conflict = await c.env.DB.prepare('SELECT id FROM forms WHERE slug = ? AND id != ?')
    .bind(slug, body.id)
    .first();
  if (conflict) {
    return c.json({ ok: false, error: `Alamat tautan "/f/${slug}" sudah dipakai formulir lain.` }, 400);
  }

  await c.env.DB.prepare(`
    INSERT INTO forms (id, slug, title, description, banner_json, quota_limit, prevent_duplicate_wa, wa_phone, wa_template, fields_json, created_at, updated_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
    ON CONFLICT(id) DO UPDATE SET
      slug = excluded.slug,
      title = excluded.title,
      description = excluded.description,
      banner_json = excluded.banner_json,
      quota_limit = excluded.quota_limit,
      prevent_duplicate_wa = excluded.prevent_duplicate_wa,
      wa_phone = excluded.wa_phone,
      wa_template = excluded.wa_template,
      fields_json = excluded.fields_json,
      updated_at = CURRENT_TIMESTAMP
  `).bind(
    body.id,
    slug,
    body.title || 'Formulir Tanpa Judul',
    body.description || '',
    JSON.stringify(body.banner || { mode: 'none' }),
    parseInt(body.quotaLimit, 10) || 0,
    body.preventDuplicateWa ? 1 : 0,
    body.waPhone || '',
    body.waTemplate || '',
    JSON.stringify(body.fields || []),
    body.createdAt || formatWibDateOnly()
  ).run();

  return c.json({ ok: true, slug });
});

app.delete('/api/forms/:formId', requireAdmin, async (c) => {
  const formId = c.req.param('formId');
  await c.env.DB.batch([
    c.env.DB.prepare('DELETE FROM submissions WHERE form_id = ?').bind(formId),
    c.env.DB.prepare('DELETE FROM forms WHERE id = ?').bind(formId)
  ]);
  return c.json({ ok: true });
});

// ---------------------------------------------------------------------------
// D. UNGGAH FOTO TERKOMPRESI (LANGSUNG SEBAGAI DATA URL UNTUK D1)
// ---------------------------------------------------------------------------
app.post('/api/upload', async (c) => {
  const formData = await c.req.formData();
  const file = formData.get('file');
  if (!file || typeof file === 'string') {
    return c.json({ ok: false, error: 'File gambar tidak ditemukan.' }, 400);
  }
  if (file.size > 900 * 1024) {
    return c.json({ ok: false, error: 'Ukuran gambar maksimal 900 KB setelah kompresi.' }, 400);
  }

  const arrayBuf = await file.arrayBuffer();
  const bytes = new Uint8Array(arrayBuf);
  let binary = '';
  for (let i = 0; i < bytes.byteLength; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  const base64 = btoa(binary);
  const mime = file.type || 'image/jpeg';
  return c.json({ ok: true, url: `data:${mime};base64,${base64}` });
});

// ---------------------------------------------------------------------------
// E. PUBLIK: AMBIL FORM & KIRIM JAWABAN (VALIDASI SERVER + ATOMIC SQL)
// ---------------------------------------------------------------------------
app.get('/api/public/:slug', async (c) => {
  const slug = decodeURIComponent(c.req.param('slug'));
  const row = await c.env.DB.prepare('SELECT * FROM forms WHERE slug = ?').bind(slug).first();
  if (!row) return c.json({ ok: false, error: 'Formulir tidak ditemukan.' }, 404);

  const countRow = await c.env.DB.prepare("SELECT COUNT(*) as cnt FROM submissions WHERE form_id = ? AND (deleted_at IS NULL OR deleted_at = '')")
    .bind(row.id)
    .first();

  return c.json({
    ok: true,
    form: {
      id: row.id,
      slug: row.slug,
      title: row.title,
      description: row.description,
      banner: JSON.parse(row.banner_json || '{"mode":"none"}'),
      quotaLimit: row.quota_limit,
      preventDuplicateWa: !!row.prevent_duplicate_wa,
      waPhone: row.wa_phone,
      waTemplate: row.wa_template,
      fields: JSON.parse(row.fields_json || '[]'),
      responseCount: countRow ? countRow.cnt : 0
    }
  });
});

app.post('/api/submit/:slug', async (c) => {
  const slug = decodeURIComponent(c.req.param('slug'));
  const row = await c.env.DB.prepare('SELECT * FROM forms WHERE slug = ?').bind(slug).first();
  if (!row) return c.json({ ok: false, error: 'Formulir tidak ditemukan.' }, 404);

  const body = await c.req.json();
  const rawAnswers = (body && typeof body.answers === 'object' && body.answers !== null) ? body.answers : {};
  const fields = JSON.parse(row.fields_json || '[]');
  const sanitizedAnswers = {};

  for (const fld of fields) {
    if (!isFieldVisibleServer(fld, rawAnswers)) {
      continue;
    }
    const val = String(rawAnswers[fld.id] || '').trim();
    if (fld.required && !val) {
      return c.json({ ok: false, error: `Kolom "${fld.label}" wajib diisi.` }, 400);
    }
    if (val) {
      if ((fld.type === 'photo' || fld.type === 'signature') && !val.startsWith('data:image/')) {
        return c.json({ ok: false, error: `Format lampiran pada "${fld.label}" tidak valid.` }, 400);
      }
      sanitizedAnswers[fld.id] = val;
    }
  }

  let normalizedWa = '';
  if (row.prevent_duplicate_wa) {
    const waField = fields.find(f =>
      (f.type === 'number' || f.type === 'text') && (
        f.label.toLowerCase().includes('wa') ||
        f.label.toLowerCase().includes('whatsapp') ||
        f.label.toLowerCase().includes('hp') ||
        f.label.toLowerCase().includes('telepon') ||
        f.label.toLowerCase().includes('kontak')
      )
    );
    if (waField && sanitizedAnswers[waField.id]) {
      normalizedWa = normalizeWaNumber(sanitizedAnswers[waField.id]);
    }
  }

  const subId = 'sub_' + Date.now().toString(36) + Math.random().toString(36).substring(2, 6);
  const submittedAt = formatWibDateTime();

  try {
    const insertRes = await c.env.DB.prepare(`
      INSERT INTO submissions (id, form_id, wa_number, answers_json, submitted_at, deleted_at)
      SELECT ?, ?, ?, ?, ?, ''
      WHERE ? <= 0 OR (SELECT COUNT(*) FROM submissions WHERE form_id = ? AND (deleted_at IS NULL OR deleted_at = '')) < ?
    `).bind(
      subId,
      row.id,
      normalizedWa,
      JSON.stringify(sanitizedAnswers),
      submittedAt,
      row.quota_limit,
      row.id,
      row.quota_limit
    ).run();

    const changes = insertRes?.meta?.changes ?? 0;
    if (changes === 0) {
      return c.json({ ok: false, error: 'Maaf, kuota pendaftaran baru saja penuh.' }, 409);
    }
  } catch (dbErr) {
    const msg = String(dbErr?.message || '');
    if (msg.includes('UNIQUE constraint failed') || msg.includes('idx_unique_form_wa')) {
      return c.json({ ok: false, error: 'Nomor WhatsApp ini sudah terdaftar sebelumnya.' }, 409);
    }
    throw dbErr;
  }

  return c.json({ ok: true, submissionId: subId });
});

// ---------------------------------------------------------------------------
// F. ADMIN: REKAP DENGAN PENCARIAN SQL D1 + PAGINASI & EKSPOR FULL
// ---------------------------------------------------------------------------
app.get('/api/responses/:formId', requireAdmin, async (c) => {
  const formId = c.req.param('formId');
  const exportAll = c.req.query('all') === '1';
  const showTrash = c.req.query('trash') === '1';
  const searchQ = String(c.req.query('q') || '').trim();
  const page = Math.max(1, parseInt(c.req.query('page') || '1', 10));
  const limit = Math.min(100, Math.max(10, parseInt(c.req.query('limit') || '20', 10)));
  const offset = (page - 1) * limit;

  const deletedCond = showTrash
    ? "(deleted_at IS NOT NULL AND deleted_at != '')"
    : "(deleted_at IS NULL OR deleted_at = '')";

  const trashRow = await c.env.DB.prepare(
    "SELECT COUNT(*) as cnt FROM submissions WHERE form_id = ? AND (deleted_at IS NOT NULL AND deleted_at != '')"
  ).bind(formId).first();
  const trashCount = trashRow ? trashRow.cnt : 0;

  let total = 0;
  let queryResult;

  if (searchQ) {
    const likePattern = `%${searchQ}%`;
    const countRow = await c.env.DB.prepare(
      `SELECT COUNT(*) as total FROM submissions WHERE form_id = ? AND ${deletedCond} AND (answers_json LIKE ? OR submitted_at LIKE ?)`
    ).bind(formId, likePattern, likePattern).first();
    total = countRow ? countRow.total : 0;

    if (exportAll) {
      queryResult = await c.env.DB.prepare(
        `SELECT id, answers_json, submitted_at, deleted_at FROM submissions WHERE form_id = ? AND ${deletedCond} AND (answers_json LIKE ? OR submitted_at LIKE ?) ORDER BY rowid DESC`
      ).bind(formId, likePattern, likePattern).all();
    } else {
      queryResult = await c.env.DB.prepare(
        `SELECT id, answers_json, submitted_at, deleted_at FROM submissions WHERE form_id = ? AND ${deletedCond} AND (answers_json LIKE ? OR submitted_at LIKE ?) ORDER BY rowid DESC LIMIT ? OFFSET ?`
      ).bind(formId, likePattern, likePattern, limit, offset).all();
    }
  } else {
    const countRow = await c.env.DB.prepare(`SELECT COUNT(*) as total FROM submissions WHERE form_id = ? AND ${deletedCond}`)
      .bind(formId)
      .first();
    total = countRow ? countRow.total : 0;

    if (exportAll) {
      queryResult = await c.env.DB.prepare(
        `SELECT id, answers_json, submitted_at, deleted_at FROM submissions WHERE form_id = ? AND ${deletedCond} ORDER BY rowid DESC`
      ).bind(formId).all();
    } else {
      queryResult = await c.env.DB.prepare(
        `SELECT id, answers_json, submitted_at, deleted_at FROM submissions WHERE form_id = ? AND ${deletedCond} ORDER BY rowid DESC LIMIT ? OFFSET ?`
      ).bind(formId, limit, offset).all();
    }
  }

  const responses = (queryResult.results || []).map(r => {
    const rawAns = JSON.parse(r.answers_json || '{}');
    const lightAns = {};
    for (const [k, v] of Object.entries(rawAns)) {
      if (typeof v === 'string' && v.startsWith('data:image/')) {
        lightAns[k] = '__MEDIA__';
      } else {
        lightAns[k] = v;
      }
    }
    return {
      id: r.id,
      answers: lightAns,
      submittedAt: r.submitted_at,
      deletedAt: r.deleted_at || ''
    };
  });

  return c.json({
    ok: true,
    responses,
    trashCount,
    pagination: {
      page,
      limit,
      total,
      totalPages: Math.max(1, Math.ceil(total / limit))
    }
  });
});

app.get('/api/media/:formId/:subId/:fieldId', requireAdmin, async (c) => {
  const { formId, subId, fieldId } = c.req.param();
  const row = await c.env.DB.prepare(
    'SELECT answers_json FROM submissions WHERE id = ? AND form_id = ?'
  ).bind(subId, formId).first();
  if (!row) return c.json({ ok: false, error: 'Data tidak ditemukan.' }, 404);
  const ans = JSON.parse(row.answers_json || '{}');
  const mediaUrl = ans[fieldId] || '';
  if (!mediaUrl || !String(mediaUrl).startsWith('data:image/')) {
    return c.json({ ok: false, error: 'Lampiran gambar tidak ditemukan.' }, 404);
  }
  return c.json({ ok: true, url: mediaUrl });
});

app.delete('/api/responses/:formId', requireAdmin, async (c) => {
  const formId = c.req.param('formId');
  const permanent = c.req.query('permanent') === '1';
  if (permanent) {
    await c.env.DB.prepare("DELETE FROM submissions WHERE form_id = ? AND (deleted_at IS NOT NULL AND deleted_at != '')").bind(formId).run();
  } else {
    const nowWib = formatWibDateTime();
    await c.env.DB.prepare("UPDATE submissions SET deleted_at = ? WHERE form_id = ? AND (deleted_at IS NULL OR deleted_at = '')").bind(nowWib, formId).run();
  }
  return c.json({ ok: true });
});

app.post('/api/responses/:formId/batch-delete', requireAdmin, async (c) => {
  const formId = c.req.param('formId');
  const body = await c.req.json();
  const ids = Array.isArray(body?.ids) ? body.ids.map(String).filter(Boolean) : [];
  if (ids.length === 0) return c.json({ ok: false, error: 'Tidak ada data yang dipilih.' }, 400);
  const nowWib = formatWibDateTime();
  const stmts = ids.map(id =>
    c.env.DB.prepare('UPDATE submissions SET deleted_at = ? WHERE id = ? AND form_id = ?').bind(nowWib, id, formId)
  );
  await c.env.DB.batch(stmts);
  return c.json({ ok: true, count: ids.length });
});

app.post('/api/responses/:formId/restore', requireAdmin, async (c) => {
  const formId = c.req.param('formId');
  const body = await c.req.json();
  if (body?.all) {
    await c.env.DB.prepare("UPDATE submissions SET deleted_at = '' WHERE form_id = ? AND (deleted_at IS NOT NULL AND deleted_at != '')").bind(formId).run();
    return c.json({ ok: true });
  }
  const ids = Array.isArray(body?.ids) ? body.ids.map(String).filter(Boolean) : [];
  if (ids.length === 0) return c.json({ ok: false, error: 'Tidak ada data yang dipilih.' }, 400);
  const stmts = ids.map(id =>
    c.env.DB.prepare("UPDATE submissions SET deleted_at = '' WHERE id = ? AND form_id = ?").bind(id, formId)
  );
  await c.env.DB.batch(stmts);
  return c.json({ ok: true, count: ids.length });
});

app.post('/api/responses/:formId/permanent-delete', requireAdmin, async (c) => {
  const formId = c.req.param('formId');
  const body = await c.req.json();
  const ids = Array.isArray(body?.ids) ? body.ids.map(String).filter(Boolean) : [];
  if (ids.length === 0) return c.json({ ok: false, error: 'Tidak ada data yang dipilih.' }, 400);
  const stmts = ids.map(id =>
    c.env.DB.prepare('DELETE FROM submissions WHERE id = ? AND form_id = ?').bind(id, formId)
  );
  await c.env.DB.batch(stmts);
  return c.json({ ok: true, count: ids.length });
});

app.all('/api/*', (c) => c.json({ ok: false, error: 'Endpoint tidak dikenal.' }, 404));

// Routing halaman publik (/f/<slug>) menyajikan SPA index.html tanpa redirect
app.get('/f/*', (c) => {
  const url = new URL(c.req.url);
  const assetUrl = new URL('/', url.origin);
  return c.env.ASSETS.fetch(new Request(assetUrl, c.req.raw));
});

// Static Assets bawaan
app.all('*', (c) => c.env.ASSETS.fetch(c.req.raw));

export default app;
