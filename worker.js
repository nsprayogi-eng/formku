const AI_MODEL = '@cf/zai-org/glm-4.7-flash';

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;

    // 1. Endpoint API
    if (path.startsWith('/api/')) {
      return handleApiRequest(request, env, url, path);
    }

    // 2. Routing halaman publik Form (/f/<slug>) & My List (/l/<slug>)
    if (path.startsWith('/f/') || path.startsWith('/l/')) {
      const assetUrl = new URL('/', url.origin);
      return env.ASSETS.fetch(new Request(assetUrl, request));
    }

    // 3. Static Assets bawaan
    return env.ASSETS.fetch(request);
  }
};

function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8' }
  });
}

function sanitizeSlug(raw) {
  return String(raw || '')
    .toLowerCase()
    .trim()
    .replace(/[^a-z0-9-]+/g, '-')
    .replace(/^-+|-+$/g, '') || ('item-' + Date.now().toString(36));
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

function parseMetaFromBannerJson(rawJson) {
  let obj = { mode: 'none' };
  try {
    obj = JSON.parse(rawJson || '{"mode":"none"}') || { mode: 'none' };
  } catch (e) {
    obj = { mode: 'none' };
  }
  const docType = obj.docType === 'mylist' ? 'mylist' : 'form';
  const collabKey = String(obj.collabKey || '');
  const allowCollabDelete = obj.allowCollabDelete !== false;
  return {
    banner: {
      mode: obj.mode || 'none',
      templateId: obj.templateId || '',
      imageUrl: obj.imageUrl || ''
    },
    docType,
    collabKey,
    allowCollabDelete
  };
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

async function checkMyListAccess(request, env, meta) {
  if (await isAuthorizedAdmin(request, env)) {
    return { allowed: true, isAdmin: true };
  }
  if (!meta.collabKey) {
    return { allowed: true, isAdmin: false };
  }
  const providedKey = (request.headers.get('X-Collab-Key') || '').trim();
  if (providedKey && providedKey === meta.collabKey) {
    return { allowed: true, isAdmin: false };
  }
  return { allowed: false, isAdmin: false };
}

async function handleApiRequest(request, env, url, path) {
  const method = request.method;

  try {
    // -----------------------------------------------------------------------
    // A. AUTENTIKASI ADMIN (TERBITKAN SIGNED TOKEN 24 JAM)
    // -----------------------------------------------------------------------
    if (path === '/api/auth' && method === 'POST') {
      const validPin = env.ADMIN_PIN || '987456';
      const providedPin = request.headers.get('X-Admin-Pin') || '';
      if (providedPin !== validPin) {
        return jsonResponse({ ok: false, error: 'PIN Admin salah.' }, 401);
      }
      const token = await createAdminSessionToken(validPin);
      return jsonResponse({ ok: true, token, expiresInHours: 24 });
    }

    if (path === '/api/session/check' && method === 'GET') {
      const ok = await isAuthorizedAdmin(request, env);
      if (!ok) return jsonResponse({ ok: false, error: 'Sesi kedaluwarsa.' }, 401);
      return jsonResponse({ ok: true });
    }

    // -----------------------------------------------------------------------
    // B. AI GENERATOR (MENDUKUNG MODE FORMULIR & MODE MY LIST)
    // -----------------------------------------------------------------------
    if (path === '/api/ai/generate-form' && method === 'POST') {
      if (!(await isAuthorizedAdmin(request, env))) {
        return jsonResponse({ ok: false, error: 'Akses ditolak.' }, 401);
      }
      if (!env.AI) {
        return jsonResponse({ ok: false, error: 'Binding Workers AI belum aktif di wrangler.toml.' }, 500);
      }

      const body = await request.json();
      const promptText = String(body.prompt || '').trim();
      const requestedDocType = body.docType === 'mylist' ? 'mylist' : 'auto';
      if (!promptText) {
        return jsonResponse({ ok: false, error: 'Tuliskan deskripsi formulir atau list yang ingin dibuat.' }, 400);
      }

      const systemInstruction = `Kamu adalah arsitek pembuat formulir online dan tabel kerja kolaboratif ("My List") berbahasa Indonesia.
Tugasmu: Ubah deskripsi kebutuhan pengguna menjadi objek JSON yang rapi, profesional, dan siap pakai.
Aturan ketat output:
1. HANYA balas dengan JSON murni tanpa teks pengantar, tanpa penjelasan, tanpa markdown backticks (\`\`\`).
2. Tentukan "docType": isi "mylist" jika pengguna meminta daftar kerja, list barang, checklist perlengkapan, inventaris, jadwal piket, atau tabel yang diedit bersama tim; isi "form" jika berupa formulir pendaftaran, survei, atau pemesanan.
3. Gunakan struktur persis seperti ini:
{
  "docType": "form",
  "title": "Judul yang Menarik",
  "description": "Petunjuk singkat pengisian",
  "quotaLimit": 0,
  "preventDuplicateWa": true,
  "bannerTemplateId": "tpl1",
  "waTemplate": "Halo Admin, saya telah mengisi {title}.\\nNama: {f0}\\nNo. WA: {f1}",
  "fields": [
    { "label": "Nama Lengkap", "type": "text", "required": true, "options": [] },
    { "label": "Nomor WhatsApp Aktif", "type": "number", "required": true, "options": [] }
  ]
}
4. Jika "docType" adalah "form", nilai "type" hanya boleh: "text", "textarea", "number", "radio", "select", "photo", "signature".
5. Jika "docType" adalah "mylist", nilai "type" hanya boleh: "text", "number", "select", "checkbox", "date" (sertakan kolom "Status" bertipe "select" dengan options ["Belum", "Proses", "Selesai"] bila relevan).
6. Jika tipe adalah "radio" atau "select", isi array "options" dengan 3-5 pilihan relevan. Jika tipe lain, isi "options": [].
7. Nilai "bannerTemplateId" pilih salah satu dari: "tpl1", "tpl2", "tpl3", "tpl4", "tpl5", "tpl6".`;

      const aiRes = await env.AI.run(AI_MODEL, {
        messages: [
          { role: 'system', content: systemInstruction },
          { role: 'user', content: requestedDocType === 'mylist' ? `Buat sebagai My List kolaboratif: ${promptText}` : promptText }
        ],
        max_tokens: 1300,
        temperature: 0.3
      });

      const rawOutput = (aiRes && aiRes.response) ? String(aiRes.response) : '';
      const jsonMatch = rawOutput.match(/\{[\s\S]*\}/);
      if (!jsonMatch) {
        return jsonResponse({ ok: false, error: 'AI gagal menyusun format, coba ulangi dengan kalimat lebih jelas.' }, 500);
      }

      const parsed = JSON.parse(jsonMatch[0]);
      const finalDocType = requestedDocType === 'mylist'
        ? 'mylist'
        : (parsed.docType === 'mylist' ? 'mylist' : 'form');

      const allowedTypes = finalDocType === 'mylist'
        ? ['text', 'number', 'select', 'checkbox', 'date']
        : ['text', 'textarea', 'number', 'radio', 'select', 'photo', 'signature'];
      const allowedBanners = ['tpl1', 'tpl2', 'tpl3', 'tpl4', 'tpl5', 'tpl6'];

      const cleanFields = (Array.isArray(parsed.fields) ? parsed.fields : []).map((f, idx) => {
        const safeType = allowedTypes.includes(f.type) ? f.type : 'text';
        const safeOpts = (safeType === 'radio' || safeType === 'select')
          ? (Array.isArray(f.options) && f.options.length ? f.options.map(String) : ['Belum', 'Proses', 'Selesai'])
          : [];
        return {
          id: 'fld_' + Date.now().toString(36) + '_' + idx,
          label: String(f.label || (finalDocType === 'mylist' ? `Kolom ${idx + 1}` : `Pertanyaan ${idx + 1}`)),
          type: safeType,
          required: Boolean(f.required),
          locked: false,
          options: safeOpts,
          condition: null
        };
      });

      if (cleanFields.length === 0) {
        cleanFields.push({
          id: 'fld_' + Date.now().toString(36) + '_0',
          label: finalDocType === 'mylist' ? 'Nama Item / Pekerjaan' : 'Nama Lengkap',
          type: 'text',
          required: true,
          locked: false,
          options: [],
          condition: null
        });
      }

      let waMsg = String(parsed.waTemplate || `Halo Admin, saya telah mengisi formulir.\nNama: {${cleanFields[0].id}}`);
      waMsg = waMsg.replace(/\{title\}/gi, String(parsed.title || 'Formulir'));
      cleanFields.forEach((cf, i) => {
        waMsg = waMsg.split(`{f${i}}`).join(`{${cf.id}}`);
        waMsg = waMsg.split(`{${cf.label}}`).join(`{${cf.id}}`);
      });

      const nameField = cleanFields.find(f => f.label.toLowerCase().includes('nama')) || cleanFields[0];
      const waField = cleanFields.find(f =>
        f.label.toLowerCase().includes('wa') || f.label.toLowerCase().includes('whatsapp') || f.label.toLowerCase().includes('hp')
      ) || cleanFields[1] || cleanFields[0];

      waMsg = waMsg
        .replace(/\{nama(?:_lengkap)?\}/gi, `{${nameField.id}}`)
        .replace(/\{(?:no_)?(?:wa|whatsapp|hp)\}/gi, `{${waField.id}}`);

      const validIds = new Set(cleanFields.map(f => f.id));
      waMsg = waMsg.replace(/\{([^}]+)\}/g, (full, inner) => (validIds.has(inner) ? full : '-'));

      const formObject = {
        id: 'form_' + Date.now().toString(36) + Math.random().toString(36).substring(2, 6),
        docType: finalDocType,
        collabKey: '',
        allowCollabDelete: true,
        title: String(parsed.title || (finalDocType === 'mylist' ? 'My List Baru AI' : 'Formulir Baru AI')),
        description: String(parsed.description || (finalDocType === 'mylist' ? 'Tabel kerja bersama tim. Klik tambah baris atau ubah status langsung.' : 'Silakan lengkapi formulir di bawah ini.')),
        slug: sanitizeSlug(parsed.title || (finalDocType === 'mylist' ? 'list-ai' : 'form-ai')) + '-' + Math.floor(100 + Math.random() * 900),
        banner: {
          mode: 'template',
          templateId: allowedBanners.includes(parsed.bannerTemplateId) ? parsed.bannerTemplateId : (finalDocType === 'mylist' ? 'tpl3' : 'tpl1'),
          imageUrl: ''
        },
        quotaLimit: finalDocType === 'mylist' ? 0 : (parseInt(parsed.quotaLimit, 10) || 0),
        preventDuplicateWa: finalDocType === 'mylist' ? false : (parsed.preventDuplicateWa !== false),
        waPhone: '',
        waTemplate: finalDocType === 'mylist' ? '' : waMsg,
        fields: cleanFields,
        createdAt: formatWibDateOnly(),
        responseCount: 0
      };

      return jsonResponse({ ok: true, form: formObject });
    }

    // -----------------------------------------------------------------------
    // B2. AI RINGKASAN & ANALISIS DATA (MENDUKUNG FORMULIR & MY LIST)
    // -----------------------------------------------------------------------
    if (path.startsWith('/api/ai/summarize-responses/') && method === 'POST') {
      if (!(await isAuthorizedAdmin(request, env))) {
        return jsonResponse({ ok: false, error: 'Akses ditolak.' }, 401);
      }
      if (!env.AI) {
        return jsonResponse({ ok: false, error: 'Binding Workers AI belum aktif di wrangler.toml.' }, 500);
      }

      const formId = path.replace('/api/ai/summarize-responses/', '');
      const formRow = await env.DB.prepare('SELECT title, banner_json, fields_json FROM forms WHERE id = ?')
        .bind(formId)
        .first();
      if (!formRow) return jsonResponse({ ok: false, error: 'Dokumen tidak ditemukan.' }, 404);

      const meta = parseMetaFromBannerJson(formRow.banner_json);
      const fields = JSON.parse(formRow.fields_json || '[]');
      const textFields = fields.filter(f => f.type !== 'photo' && f.type !== 'signature');

      let compiledLines = [];
      if (meta.docType === 'mylist') {
        const { results: rows } = await env.DB.prepare(
          'SELECT values_json, updated_by, updated_at FROM mylist_rows WHERE form_id = ? ORDER BY rowid ASC LIMIT 150'
        ).bind(formId).all();

        if (!rows || rows.length === 0) {
          return jsonResponse({ ok: false, error: 'Belum ada baris data pada My List ini untuk dianalisis AI.' }, 400);
        }

        compiledLines = rows.map((row, idx) => {
          const vals = JSON.parse(row.values_json || '{}');
          const pairs = textFields.map(f => {
            const rawV = vals[f.id];
            const val = f.type === 'checkbox' ? (rawV ? 'Selesai' : 'Belum') : String(rawV || '-').trim().slice(0, 180);
            return `${f.label}: ${val}`;
          });
          const editorTag = row.updated_by ? ` [oleh ${row.updated_by}]` : '';
          return `#${idx + 1} (${row.updated_at}${editorTag}) -> ${pairs.join(' | ')}`;
        });
      } else {
        const { results: subRows } = await env.DB.prepare(
          'SELECT answers_json, submitted_at FROM submissions WHERE form_id = ? ORDER BY rowid DESC LIMIT 120'
        ).bind(formId).all();

        if (!subRows || subRows.length === 0) {
          return jsonResponse({ ok: false, error: 'Belum ada data pendaftar untuk dianalisis AI.' }, 400);
        }

        compiledLines = subRows.map((row, idx) => {
          const ans = JSON.parse(row.answers_json || '{}');
          const pairs = textFields.map(f => {
            const val = String(ans[f.id] || '-').trim().slice(0, 180);
            return `${f.label}: ${val}`;
          });
          return `#${idx + 1} (${row.submitted_at}) -> ${pairs.join(' | ')}`;
        });
      }

      let payloadText = compiledLines.join('\n');
      if (payloadText.length > 9500) {
        payloadText = payloadText.slice(0, 9500) + '\n... (sebagian data dipotong untuk batas konteks)';
      }

      const summaryPrompt = meta.docType === 'mylist'
        ? `Kamu adalah koordinator operasional dan analis data berbahasa Indonesia.
Analisislah daftar kerja / barang "${formRow.title}" berikut (total ${compiledLines.length} baris).

Berikan laporan ringkas & praktis:
1. STATUS KESELURUHAN: Persentase/jumlah item yang sudah selesai, sedang diproses, dan belum dikerjakan.
2. ITEM PRIORITAS / TERTUNDA: Daftar item penting yang masih tertunda atau butuh perhatian segera.
3. DISTRIBUSI PIC / KATEGORI: Ringkasan pembagian tugas atau kelompok barang.
4. REKOMENDASI TINDAK LANJUT: 2-3 langkah konkret berikutnya untuk tim.

DATA MY LIST:
${payloadText}`
        : `Kamu adalah analis data acara dan bisnis profesional berbahasa Indonesia.
Analisislah data pendaftar formulir "${formRow.title}" berikut (total ${compiledLines.length} pendaftar).

Berikan laporan ringkas, tajam, dan terstruktur:
1. RINGKASAN UMUM: Gambaran singkat profil & antusiasme pendaftar.
2. DISTRIBUSI & TREN PILIHAN: Pola jawaban yang paling banyak dipilih beserta perkiraan jumlah/persentasenya.
3. POIN MENONJOL / ASPIRASI PENTING: Rangkuman masukan atau catatan penting dari jawaban isian teks.
4. REKOMENDASI TINDAK LANJUT ADMIN: 2-3 saran langkah praktis untuk panitia/admin berdasarkan data ini.

DATA PENDAFTAR:
${payloadText}`;

      const aiRes = await env.AI.run(AI_MODEL, {
        messages: [
          { role: 'system', content: 'Kamu adalah asisten analis data yang akurat, ringkas, dan objektif.' },
          { role: 'user', content: summaryPrompt }
        ],
        max_tokens: 1100,
        temperature: 0.25
      });

      const summaryText = (aiRes && aiRes.response) ? String(aiRes.response).trim() : '';
      if (!summaryText) {
        return jsonResponse({ ok: false, error: 'AI gagal menghasilkan ringkasan. Silakan coba lagi.' }, 500);
      }

      return jsonResponse({
        ok: true,
        analyzedCount: compiledLines.length,
        summary: summaryText
      });
    }

    // -----------------------------------------------------------------------
    // C. ADMIN: DAFTAR FORMULIR & MY LIST + SIMPAN KONFIGURASI
    // -----------------------------------------------------------------------
    if (path === '/api/forms' && method === 'GET') {
      if (!(await isAuthorizedAdmin(request, env))) return jsonResponse({ ok: false, error: 'Akses ditolak.' }, 401);

      const { results } = await env.DB.prepare(`
        SELECT f.*,
          (SELECT COUNT(*) FROM submissions s WHERE s.form_id = f.id) as sub_count,
          (SELECT COUNT(*) FROM mylist_rows m WHERE m.form_id = f.id) as list_count
        FROM forms f
        ORDER BY f.updated_at DESC
      `).all();

      const forms = results.map(row => {
        const meta = parseMetaFromBannerJson(row.banner_json);
        return {
          id: row.id,
          slug: row.slug,
          docType: meta.docType,
          collabKey: meta.collabKey,
          allowCollabDelete: meta.allowCollabDelete,
          title: row.title,
          description: row.description,
          banner: meta.banner,
          quotaLimit: row.quota_limit,
          preventDuplicateWa: !!row.prevent_duplicate_wa,
          waPhone: row.wa_phone,
          waTemplate: row.wa_template,
          fields: JSON.parse(row.fields_json || '[]'),
          createdAt: row.created_at,
          responseCount: meta.docType === 'mylist' ? (row.list_count || 0) : (row.sub_count || 0)
        };
      });

      return jsonResponse({ ok: true, forms });
    }

    if (path === '/api/forms' && method === 'POST') {
      if (!(await isAuthorizedAdmin(request, env))) return jsonResponse({ ok: false, error: 'Akses ditolak.' }, 401);

      const body = await request.json();
      const slug = sanitizeSlug(body.slug || body.title);
      const docType = body.docType === 'mylist' ? 'mylist' : 'form';

      const conflict = await env.DB.prepare('SELECT id FROM forms WHERE slug = ? AND id != ?')
        .bind(slug, body.id)
        .first();
      if (conflict) {
        const prefix = docType === 'mylist' ? '/l/' : '/f/';
        return jsonResponse({ ok: false, error: `Alamat tautan "${prefix}${slug}" sudah dipakai dokumen lain.` }, 400);
      }

      const bannerPayload = {
        mode: body.banner?.mode || 'none',
        templateId: body.banner?.templateId || '',
        imageUrl: body.banner?.imageUrl || '',
        docType,
        collabKey: String(body.collabKey || '').trim(),
        allowCollabDelete: body.allowCollabDelete !== false
      };

      await env.DB.prepare(`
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
        body.title || (docType === 'mylist' ? 'My List Tanpa Judul' : 'Formulir Tanpa Judul'),
        body.description || '',
        JSON.stringify(bannerPayload),
        parseInt(body.quotaLimit, 10) || 0,
        body.preventDuplicateWa ? 1 : 0,
        body.waPhone || '',
        body.waTemplate || '',
        JSON.stringify(body.fields || []),
        body.createdAt || formatWibDateOnly()
      ).run();

      return jsonResponse({ ok: true, slug });
    }

    if (path.startsWith('/api/forms/') && method === 'DELETE') {
      if (!(await isAuthorizedAdmin(request, env))) return jsonResponse({ ok: false, error: 'Akses ditolak.' }, 401);
      const formId = path.replace('/api/forms/', '');
      await env.DB.batch([
        env.DB.prepare('DELETE FROM submissions WHERE form_id = ?').bind(formId),
        env.DB.prepare('DELETE FROM mylist_rows WHERE form_id = ?').bind(formId),
        env.DB.prepare('DELETE FROM forms WHERE id = ?').bind(formId)
      ]);
      return jsonResponse({ ok: true });
    }

    // -----------------------------------------------------------------------
    // D. UNGGAH FOTO TERKOMPRESI (LANGSUNG SEBAGAI DATA URL UNTUK D1)
    // -----------------------------------------------------------------------
    if (path === '/api/upload' && method === 'POST') {
      const formData = await request.formData();
      const file = formData.get('file');
      if (!file || typeof file === 'string') {
        return jsonResponse({ ok: false, error: 'File gambar tidak ditemukan.' }, 400);
      }
      if (file.size > 900 * 1024) {
        return jsonResponse({ ok: false, error: 'Ukuran gambar maksimal 900 KB setelah kompresi.' }, 400);
      }

      const arrayBuf = await file.arrayBuffer();
      const bytes = new Uint8Array(arrayBuf);
      let binary = '';
      for (let i = 0; i < bytes.byteLength; i++) {
        binary += String.fromCharCode(bytes[i]);
      }
      const base64 = btoa(binary);
      const mime = file.type || 'image/jpeg';
      return jsonResponse({ ok: true, url: `data:${mime};base64,${base64}` });
    }

    // -----------------------------------------------------------------------
    // E. PUBLIK FORM: AMBIL FORM & KIRIM JAWABAN (VALIDASI SERVER + ATOMIC SQL)
    // -----------------------------------------------------------------------
    if (path.startsWith('/api/public/') && method === 'GET') {
      const slug = decodeURIComponent(path.replace('/api/public/', ''));
      const row = await env.DB.prepare('SELECT * FROM forms WHERE slug = ?').bind(slug).first();
      if (!row) return jsonResponse({ ok: false, error: 'Formulir tidak ditemukan.' }, 404);

      const meta = parseMetaFromBannerJson(row.banner_json);
      if (meta.docType === 'mylist') {
        return jsonResponse({ ok: false, error: 'Tautan ini adalah My List kolaboratif. Buka melalui /l/' + row.slug }, 400);
      }

      const countRow = await env.DB.prepare('SELECT COUNT(*) as cnt FROM submissions WHERE form_id = ?')
        .bind(row.id)
        .first();

      // Mencegah kebocoran collabKey / meta sensitif My List di payload public form
      const safeBanner = meta.banner || { mode: 'none' };
      return jsonResponse({
        ok: true,
        form: {
          id: row.id,
          slug: row.slug,
          docType: 'form',
          title: row.title,
          description: row.description,
          banner: safeBanner,
          quotaLimit: row.quota_limit,
          preventDuplicateWa: !!row.prevent_duplicate_wa,
          waPhone: row.wa_phone,
          waTemplate: row.wa_template,
          fields: JSON.parse(row.fields_json || '[]'),
          responseCount: countRow ? countRow.cnt : 0
        }
      });
    }

    if (path.startsWith('/api/submit/') && method === 'POST') {
      const slug = decodeURIComponent(path.replace('/api/submit/', ''));
      const row = await env.DB.prepare('SELECT * FROM forms WHERE slug = ?').bind(slug).first();
      if (!row) return jsonResponse({ ok: false, error: 'Formulir tidak ditemukan.' }, 404);

      const body = await request.json();
      const rawAnswers = (body && typeof body.answers === 'object' && body.answers !== null) ? body.answers : {};
      const fields = JSON.parse(row.fields_json || '[]');
      const sanitizedAnswers = {};

      for (const fld of fields) {
        if (!isFieldVisibleServer(fld, rawAnswers)) {
          continue;
        }
        const val = String(rawAnswers[fld.id] || '').trim();
        if (fld.required && !val) {
          return jsonResponse({ ok: false, error: `Kolom "${fld.label}" wajib diisi.` }, 400);
        }
        if (val) {
          if ((fld.type === 'photo' || fld.type === 'signature') && !val.startsWith('data:image/')) {
            return jsonResponse({ ok: false, error: `Format lampiran pada "${fld.label}" tidak valid.` }, 400);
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
            f.label.toLowerCase().includes('telepon')
          )
        );
        if (waField && sanitizedAnswers[waField.id]) {
          normalizedWa = normalizeWaNumber(sanitizedAnswers[waField.id]);
        }
      }

      const subId = 'sub_' + Date.now().toString(36) + Math.random().toString(36).substring(2, 6);
      const submittedAt = formatWibDateTime();

      try {
        const insertRes = await env.DB.prepare(`
          INSERT INTO submissions (id, form_id, wa_number, answers_json, submitted_at)
          SELECT ?, ?, ?, ?, ?
          WHERE ? <= 0 OR (SELECT COUNT(*) FROM submissions WHERE form_id = ?) < ?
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
          return jsonResponse({ ok: false, error: 'Maaf, kuota pendaftaran baru saja penuh.' }, 409);
        }
      } catch (dbErr) {
        const msg = String(dbErr?.message || '');
        if (msg.includes('UNIQUE constraint failed') || msg.includes('idx_unique_form_wa')) {
          return jsonResponse({ ok: false, error: 'Nomor WhatsApp ini sudah terdaftar sebelumnya.' }, 409);
        }
        throw dbErr;
      }

      return jsonResponse({ ok: true, submissionId: subId });
    }

    // -----------------------------------------------------------------------
    // F. ADMIN: REKAP FORMULIR DENGAN PENCARIAN SQL D1 + PAGINASI
    // -----------------------------------------------------------------------
    if (path.startsWith('/api/responses/') && method === 'GET') {
      if (!(await isAuthorizedAdmin(request, env))) return jsonResponse({ ok: false, error: 'Akses ditolak.' }, 401);
      const formId = path.replace('/api/responses/', '');

      const exportAll = url.searchParams.get('all') === '1';
      const searchQ = String(url.searchParams.get('q') || '').trim();
      const page = Math.max(1, parseInt(url.searchParams.get('page') || '1', 10));
      const limit = Math.min(100, Math.max(10, parseInt(url.searchParams.get('limit') || '50', 10)));
      const offset = (page - 1) * limit;

      let total = 0;
      let queryResult;

      if (searchQ) {
        const likePattern = `%${searchQ}%`;
        const countRow = await env.DB.prepare(
          'SELECT COUNT(*) as total FROM submissions WHERE form_id = ? AND (answers_json LIKE ? OR submitted_at LIKE ?)'
        ).bind(formId, likePattern, likePattern).first();
        total = countRow ? countRow.total : 0;

        if (exportAll) {
          queryResult = await env.DB.prepare(
            'SELECT id, answers_json, submitted_at FROM submissions WHERE form_id = ? AND (answers_json LIKE ? OR submitted_at LIKE ?) ORDER BY rowid DESC'
          ).bind(formId, likePattern, likePattern).all();
        } else {
          queryResult = await env.DB.prepare(
            'SELECT id, answers_json, submitted_at FROM submissions WHERE form_id = ? AND (answers_json LIKE ? OR submitted_at LIKE ?) ORDER BY rowid DESC LIMIT ? OFFSET ?'
          ).bind(formId, likePattern, likePattern, limit, offset).all();
        }
      } else {
        const countRow = await env.DB.prepare('SELECT COUNT(*) as total FROM submissions WHERE form_id = ?')
          .bind(formId)
          .first();
        total = countRow ? countRow.total : 0;

        if (exportAll) {
          queryResult = await env.DB.prepare(
            'SELECT id, answers_json, submitted_at FROM submissions WHERE form_id = ? ORDER BY rowid DESC'
          ).bind(formId).all();
        } else {
          queryResult = await env.DB.prepare(
            'SELECT id, answers_json, submitted_at FROM submissions WHERE form_id = ? ORDER BY rowid DESC LIMIT ? OFFSET ?'
          ).bind(formId, limit, offset).all();
        }
      }

      const responses = (queryResult.results || []).map(r => ({
        id: r.id,
        answers: JSON.parse(r.answers_json || '{}'),
        submittedAt: r.submitted_at
      }));

      return jsonResponse({
        ok: true,
        responses,
        pagination: {
          page,
          limit,
          total,
          totalPages: Math.max(1, Math.ceil(total / limit))
        }
      });
    }

    if (path.startsWith('/api/responses/') && method === 'DELETE') {
      if (!(await isAuthorizedAdmin(request, env))) return jsonResponse({ ok: false, error: 'Akses ditolak.' }, 401);
      const formId = path.replace('/api/responses/', '');
      await env.DB.prepare('DELETE FROM submissions WHERE form_id = ?').bind(formId).run();
      return jsonResponse({ ok: true });
    }

    // -----------------------------------------------------------------------
    // G. MY LIST KOLABORATIF: MULTI-ISI & MULTI-EDIT VIA LINK (/l/<slug>)
    // -----------------------------------------------------------------------
    if (path.startsWith('/api/mylist/')) {
      const subPath = path.replace('/api/mylist/', '');
      const parts = subPath.split('/');
      const slug = decodeURIComponent(parts[0] || '');
      const action = parts[1] || '';
      const rowId = decodeURIComponent(parts[2] || '');

      const docRow = await env.DB.prepare('SELECT * FROM forms WHERE slug = ?').bind(slug).first();
      if (!docRow) return jsonResponse({ ok: false, error: 'My List tidak ditemukan.' }, 404);

      const meta = parseMetaFromBannerJson(docRow.banner_json);
      if (meta.docType !== 'mylist') {
        return jsonResponse({ ok: false, error: 'Tautan ini bukan tipe My List kolaboratif.' }, 400);
      }

      const access = await checkMyListAccess(request, env, meta);
      if (!access.allowed) {
        return jsonResponse({
          ok: false,
          requiresKey: true,
          title: docRow.title,
          error: 'Masukkan kode akses kolaborasi untuk membuka My List ini.'
        }, 403);
      }

      const columns = JSON.parse(docRow.fields_json || '[]');

      // 1. GET /api/mylist/:slug -> Ambil metadata My List + seluruh baris (dengan pencarian opsional)
      if (!action && method === 'GET') {
        const searchQ = String(url.searchParams.get('q') || '').trim();
        let rowsRes;
        if (searchQ) {
          const likePattern = `%${searchQ}%`;
          rowsRes = await env.DB.prepare(
            'SELECT id, values_json, version, updated_by, created_at, updated_at FROM mylist_rows WHERE form_id = ? AND (values_json LIKE ? OR updated_by LIKE ?) ORDER BY rowid ASC LIMIT 300'
          ).bind(docRow.id, likePattern, likePattern).all();
        } else {
          rowsRes = await env.DB.prepare(
            'SELECT id, values_json, version, updated_by, created_at, updated_at FROM mylist_rows WHERE form_id = ? ORDER BY rowid ASC LIMIT 300'
          ).bind(docRow.id).all();
        }

        const rows = (rowsRes.results || []).map(r => ({
          id: r.id,
          values: JSON.parse(r.values_json || '{}'),
          version: r.version || 1,
          updatedBy: r.updated_by || '',
          createdAt: r.created_at,
          updatedAt: r.updated_at
        }));

        return jsonResponse({
          ok: true,
          isAdmin: access.isAdmin,
          list: {
            id: docRow.id,
            slug: docRow.slug,
            title: docRow.title,
            description: docRow.description,
            banner: meta.banner,
            allowCollabDelete: meta.allowCollabDelete,
            columns
          },
          rows
        });
      }

      // 2. POST /api/mylist/:slug/rows -> Tambah baris baru
      if (action === 'rows' && !rowId && method === 'POST') {
        const body = await request.json();
        const rawVals = (body && typeof body.values === 'object' && body.values !== null) ? body.values : {};
        const editorName = String(body.updatedBy || '').trim().slice(0, 40);
        const sanitized = {};

        for (const col of columns) {
          if (col.locked && !access.isAdmin) {
            sanitized[col.id] = col.type === 'checkbox' ? false : '';
            continue;
          }
          if (col.type === 'checkbox') {
            sanitized[col.id] = Boolean(rawVals[col.id]);
          } else {
            const val = String(rawVals[col.id] ?? '').trim();
            if (col.required && !val) {
              return jsonResponse({ ok: false, error: `Kolom "${col.label}" wajib diisi.` }, 400);
            }
            if (val && col.type === 'number' && !/^-?\d+(\.\d+)?$/.test(val)) {
              return jsonResponse({ ok: false, error: `Kolom "${col.label}" harus berupa angka.` }, 400);
            }
            if (val && col.type === 'select' && Array.isArray(col.options) && col.options.length > 0 && !col.options.includes(val)) {
              return jsonResponse({ ok: false, error: `Pilihan pada "${col.label}" tidak valid.` }, 400);
            }
            sanitized[col.id] = val;
          }
        }

        const newRowId = 'row_' + Date.now().toString(36) + Math.random().toString(36).substring(2, 6);
        const nowWib = formatWibDateTime();

        await env.DB.prepare(`
          INSERT INTO mylist_rows (id, form_id, values_json, version, updated_by, created_at, updated_at)
          VALUES (?, ?, ?, 1, ?, ?, ?)
        `).bind(newRowId, docRow.id, JSON.stringify(sanitized), editorName, nowWib, nowWib).run();

        return jsonResponse({
          ok: true,
          row: {
            id: newRowId,
            values: sanitized,
            version: 1,
            updatedBy: editorName,
            createdAt: nowWib,
            updatedAt: nowWib
          }
        });
      }

      // 3. PATCH /api/mylist/:slug/rows/:rowId -> Edit baris dengan Optimistic Concurrency (version)
      if (action === 'rows' && rowId && method === 'PATCH') {
        const existing = await env.DB.prepare(
          'SELECT id, values_json, version, updated_by, created_at, updated_at FROM mylist_rows WHERE id = ? AND form_id = ?'
        ).bind(rowId, docRow.id).first();

        if (!existing) {
          return jsonResponse({ ok: false, error: 'Baris sudah dihapus atau tidak ditemukan.' }, 404);
        }

        const body = await request.json();
        const clientVersion = parseInt(body.version, 10) || 0;
        const currentVersion = existing.version || 1;

        if (clientVersion > 0 && clientVersion !== currentVersion) {
          return jsonResponse({
            ok: false,
            conflict: true,
            error: `Baris ini baru saja diubah oleh ${existing.updated_by || 'anggota tim lain'} pada ${existing.updated_at}. Muat ulang baris terbaru terlebih dahulu.`,
            latestRow: {
              id: existing.id,
              values: JSON.parse(existing.values_json || '{}'),
              version: currentVersion,
              updatedBy: existing.updated_by || '',
              createdAt: existing.created_at,
              updatedAt: existing.updated_at
            }
          }, 409);
        }

        const currentVals = JSON.parse(existing.values_json || '{}');
        const incomingVals = (body && typeof body.values === 'object' && body.values !== null) ? body.values : {};
        const editorName = String(body.updatedBy || '').trim().slice(0, 40);
        const mergedVals = { ...currentVals };

        for (const col of columns) {
          if (!(col.id in incomingVals)) continue;
          if (col.locked && !access.isAdmin) {
            continue;
          }
          if (col.type === 'checkbox') {
            mergedVals[col.id] = Boolean(incomingVals[col.id]);
          } else {
            const val = String(incomingVals[col.id] ?? '').trim();
            if (col.required && !val) {
              return jsonResponse({ ok: false, error: `Kolom "${col.label}" wajib diisi.` }, 400);
            }
            if (val && col.type === 'number' && !/^-?\d+(\.\d+)?$/.test(val)) {
              return jsonResponse({ ok: false, error: `Kolom "${col.label}" harus berupa angka.` }, 400);
            }
            if (val && col.type === 'select' && Array.isArray(col.options) && col.options.length > 0 && !col.options.includes(val)) {
              return jsonResponse({ ok: false, error: `Pilihan pada "${col.label}" tidak valid.` }, 400);
            }
            mergedVals[col.id] = val;
          }
        }

        const nextVersion = currentVersion + 1;
        const nowWib = formatWibDateTime();

        const updRes = await env.DB.prepare(`
          UPDATE mylist_rows
          SET values_json = ?, version = ?, updated_by = ?, updated_at = ?
          WHERE id = ? AND form_id = ? AND version = ?
        `).bind(
          JSON.stringify(mergedVals),
          nextVersion,
          editorName,
          nowWib,
          rowId,
          docRow.id,
          currentVersion
        ).run();

        if ((updRes?.meta?.changes ?? 0) === 0) {
          const latest = await env.DB.prepare(
            'SELECT id, values_json, version, updated_by, created_at, updated_at FROM mylist_rows WHERE id = ? AND form_id = ?'
          ).bind(rowId, docRow.id).first();
          return jsonResponse({
            ok: false,
            conflict: true,
            error: 'Terjadi bentrok edit bersamaan. Silakan segarkan daftar untuk melihat perubahan terbaru.',
            latestRow: latest ? {
              id: latest.id,
              values: JSON.parse(latest.values_json || '{}'),
              version: latest.version || 1,
              updatedBy: latest.updated_by || '',
              createdAt: latest.created_at,
              updatedAt: latest.updated_at
            } : null
          }, 409);
        }

        return jsonResponse({
          ok: true,
          row: {
            id: rowId,
            values: mergedVals,
            version: nextVersion,
            updatedBy: editorName,
            createdAt: existing.created_at,
            updatedAt: nowWib
          }
        });
      }

      // 4. DELETE /api/mylist/:slug/rows/:rowId -> Hapus 1 baris
      if (action === 'rows' && rowId && method === 'DELETE') {
        if (!access.isAdmin && !meta.allowCollabDelete) {
          return jsonResponse({ ok: false, error: 'Penghapusan baris dinonaktifkan oleh Admin.' }, 403);
        }
        await env.DB.prepare('DELETE FROM mylist_rows WHERE id = ? AND form_id = ?')
          .bind(rowId, docRow.id)
          .run();
        return jsonResponse({ ok: true });
      }

      // 5. DELETE /api/mylist/:slug/clear -> Kosongkan seluruh baris (Khusus Admin)
      if (action === 'clear' && method === 'DELETE') {
        if (!access.isAdmin) {
          return jsonResponse({ ok: false, error: 'Hanya Admin yang dapat mengosongkan seluruh isi My List.' }, 403);
        }
        await env.DB.prepare('DELETE FROM mylist_rows WHERE form_id = ?').bind(docRow.id).run();
        return jsonResponse({ ok: true });
      }
    }

    return jsonResponse({ ok: false, error: 'Endpoint tidak dikenal.' }, 404);
  } catch (err) {
    return jsonResponse({ ok: false, error: err.message || 'Kesalahan server internal.' }, 500);
  }
}
