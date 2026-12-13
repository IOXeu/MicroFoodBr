const JSON_HEADERS = { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' }
const SESSION_COOKIE = 'mf_admin_session'
const SESSION_SECONDS = 8 * 60 * 60
const ORDER_STATUSES = new Set(['pending', 'confirmed', 'preparing', 'ready', 'delivered', 'cancelled'])

function json(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), { status, headers: { ...JSON_HEADERS, ...extraHeaders } })
}

function error(message, status = 400, extraHeaders = {}) {
  return json({ error: message }, status, extraHeaders)
}

function cleanString(value, maxLength) {
  return typeof value === 'string' ? value.trim().slice(0, maxLength) : ''
}

function secureEqual(a, b) {
  const left = new TextEncoder().encode(String(a))
  const right = new TextEncoder().encode(String(b))
  let mismatch = left.length ^ right.length
  const length = Math.max(left.length, right.length)
  for (let i = 0; i < length; i++) mismatch |= (left[i] || 0) ^ (right[i] || 0)
  return mismatch === 0
}

function toBase64Url(bytes) {
  let binary = ''
  for (const byte of bytes) binary += String.fromCharCode(byte)
  return btoa(binary).replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_')
}

function fromBase64Url(value) {
  const base64 = value.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - value.length % 4) % 4)
  const binary = atob(base64)
  return Uint8Array.from(binary, (char) => char.charCodeAt(0))
}

async function signSessionPayload(payload, secret) {
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign'])
  return new Uint8Array(await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(payload)))
}

async function createSession(secret) {
  const payload = toBase64Url(new TextEncoder().encode(JSON.stringify({ exp: Math.floor(Date.now() / 1000) + SESSION_SECONDS })))
  const signature = toBase64Url(await signSessionPayload(payload, secret))
  return `${payload}.${signature}`
}

function cookieValue(request, name) {
  const prefix = `${name}=`
  const entry = (request.headers.get('cookie') || '').split(';').map((part) => part.trim()).find((part) => part.startsWith(prefix))
  return entry ? entry.slice(prefix.length) : ''
}

async function validSession(request, secret) {
  const value = cookieValue(request, SESSION_COOKIE)
  const [payload, signature, extra] = value.split('.')
  if (!payload || !signature || extra) return false
  try {
    const expected = await signSessionPayload(payload, secret)
    if (!secureEqual(expected, fromBase64Url(signature))) return false
    const decoded = new TextDecoder().decode(fromBase64Url(payload))
    const session = JSON.parse(decoded)
    return Number.isInteger(session.exp) && session.exp > Math.floor(Date.now() / 1000)
  } catch {
    return false
  }
}

async function isAdmin(request, env) {
  if (!env.ADMIN_TOKEN) return false
  const bearer = request.headers.get('authorization')?.replace(/^Bearer\s+/i, '')
  if (bearer && secureEqual(bearer, env.ADMIN_TOKEN)) return true
  return validSession(request, env.ADMIN_TOKEN)
}

function sameOrigin(request) {
  const origin = request.headers.get('origin')
  if (!origin) return true
  try { return new URL(origin).origin === new URL(request.url).origin } catch { return false }
}

async function readJson(request, maxBytes = 32_768) {
  const raw = await request.text()
  if (new TextEncoder().encode(raw).byteLength > maxBytes) throw new Error('PAYLOAD_TOO_LARGE')
  try { return JSON.parse(raw) } catch { throw new Error('INVALID_JSON') }
}

function sessionCookie(value, maxAge = SESSION_SECONDS) {
  return `${SESSION_COOKIE}=${value}; Path=/; Max-Age=${maxAge}; Secure; HttpOnly; SameSite=Strict`
}

async function adminLogin(request, env) {
  if (!sameOrigin(request)) return error('Origem não autorizada', 403)
  if (!env.ADMIN_TOKEN) return error('Configure o segredo ADMIN_TOKEN no Worker antes de entrar', 503)
  let body
  try { body = await readJson(request, 4_096) } catch { return error('Solicitação inválida') }
  const password = typeof body?.password === 'string' ? body.password : ''
  if (!secureEqual(password, env.ADMIN_TOKEN)) return error('Senha incorreta', 401)
  const session = await createSession(env.ADMIN_TOKEN)
  return json({ ok: true }, 200, { 'set-cookie': sessionCookie(session) })
}

function adminLogout() {
  return json({ ok: true }, 200, { 'set-cookie': sessionCookie('', 0) })
}

const MERCHANT_COOKIE = 'mf_merchant_session'
// Hash de mentira, só para o tempo de resposta ser parecido quando o e-mail não existe.
const DUMMY_PASSWORD_HASH = 'pbkdf2-sha256$100000$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA='

async function verifyPassword(password, storedHash) {
  const [algorithm, iterations, salt, hash] = String(storedHash || '').split('$')
  if (algorithm !== 'pbkdf2-sha256' || !iterations || !salt || !hash) return false
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveBits'])
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', salt: fromBase64Url(salt), iterations: Number(iterations), hash: 'SHA-256' }, key, 256)
  let text = ''
  for (const byte of new Uint8Array(bits)) text += String.fromCharCode(byte)
  return secureEqual(btoa(text), hash)
}

function merchantCookie(value, maxAge = SESSION_SECONDS) {
  return `${MERCHANT_COOKIE}=${value}; Path=/; Max-Age=${maxAge}; Secure; HttpOnly; SameSite=Strict`
}

async function createMerchantSession(secret, merchantId, email) {
  const payload = toBase64Url(new TextEncoder().encode(JSON.stringify({ mid: merchantId, email, exp: Math.floor(Date.now() / 1000) + SESSION_SECONDS })))
  const signature = toBase64Url(await signSessionPayload(payload, secret))
  return `${payload}.${signature}`
}

// Devolve { mid, email } se o cookie do lojista for válido; senão, null.
async function readMerchantSession(request, env) {
  if (!env.SESSION_SECRET) return null
  const [payload, signature, extra] = cookieValue(request, MERCHANT_COOKIE).split('.')
  if (!payload || !signature || extra) return null
  try {
    const expected = await signSessionPayload(payload, env.SESSION_SECRET)
    if (!secureEqual(expected, fromBase64Url(signature))) return null
    const session = JSON.parse(new TextDecoder().decode(fromBase64Url(payload)))
    if (!Number.isInteger(session.mid) || !Number.isInteger(session.exp) || session.exp <= Math.floor(Date.now() / 1000)) return null
    return { mid: session.mid, email: String(session.email || '') }
  } catch {
    return null
  }
}

async function merchantLogin(request, env) {
  if (!sameOrigin(request)) return error('Origem não autorizada', 403)
  if (!env.SESSION_SECRET) return error('Login indisponível: falta configurar o segredo SESSION_SECRET no Worker', 503)
  let body
  try { body = await readJson(request, 4_096) } catch { return error('Solicitação inválida') }
  const email = cleanString(body?.email, 254).toLowerCase()
  const password = typeof body?.password === 'string' ? body.password : ''
  if (!email || !password) return error('Informe e-mail e senha', 422)

  const user = await env.DB.prepare(`
    SELECT u.id, u.merchant_id, u.password_hash, u.active, m.status AS merchant_status
    FROM merchant_users u JOIN merchants m ON m.id = u.merchant_id
    WHERE u.email = ?
  `).bind(email).first()

  const passwordOk = await verifyPassword(password, user ? user.password_hash : DUMMY_PASSWORD_HASH)
  if (!user || !user.active || !passwordOk) return error('E-mail ou senha incorretos', 401)
  if (user.merchant_status === 'suspended' || user.merchant_status === 'cancelled') {
    return error('Acesso suspenso. Fale com o suporte pelo WhatsApp', 403)
  }
  try {
    await env.DB.prepare('UPDATE merchant_users SET last_login_at = CURRENT_TIMESTAMP WHERE id = ?').bind(user.id).run()
  } catch (err) { console.error('Falha ao registrar último login:', err) }

  const session = await createMerchantSession(env.SESSION_SECRET, user.merchant_id, email)
  return json({ ok: true }, 200, { 'set-cookie': merchantCookie(session) })
}

function merchantLogout() {
  return json({ ok: true }, 200, { 'set-cookie': merchantCookie('', 0) })
}

async function merchantSession(request, env) {
  const session = await readMerchantSession(request, env)
  if (!session) return error('Não autorizado', 401)
  const merchant = await env.DB.prepare('SELECT id, business_name, trial_ends_at, status FROM merchants WHERE id = ?').bind(session.mid).first()
  if (!merchant || merchant.status === 'suspended' || merchant.status === 'cancelled') return error('Não autorizado', 401)
  return json({ ok: true, merchant: { id: merchant.id, businessName: merchant.business_name, email: session.email, trialEndsAt: merchant.trial_ends_at } })
}

const STORE_CATEGORIES = ['Hot dog', 'Pizza', 'Açaí', 'Marmita', 'Doceria', 'Lanches', 'Espetaria / Churrasco', 'Bar', 'Pastelaria', 'Sorveteria', 'Restaurante', 'Salgados', 'Outro']
// Loja = 1 estrutura (como o cardápio é organizado) + 1 estilo (cores e tipografia): 6 x 8 = 48 combinações.
// No banco D1 a estrutura é o número 1 a 6 (coluna theme INTEGER) e o estilo é o número 1 a 8 (coluna skin, criada sozinha).
const STORE_LAYOUTS = ['lista', 'grade', 'receita', 'faixa', 'vitrine', 'compacto']
const STORE_SKINS = ['urbano', 'caseiro', 'doce', 'cantina', 'fresco', 'festa', 'sushi', 'brasa']
const layoutToNumber = (name) => { const i = STORE_LAYOUTS.indexOf(name); return i >= 0 ? i + 1 : 1 }
const layoutToName = (num) => STORE_LAYOUTS[Number(num) - 1] || STORE_LAYOUTS[0]
const skinToNumber = (name) => { const i = STORE_SKINS.indexOf(name); return i >= 0 ? i + 1 : 1 }
const skinToName = (num) => STORE_SKINS[Number(num) - 1] || STORE_SKINS[0]
let skinColumnReady = false
async function ensureSkinColumn(env) {
  if (skinColumnReady) return true
  try {
    const { results } = await env.DB.prepare('PRAGMA table_info(merchants)').all()
    if (!(results || []).some((c) => c.name === 'skin')) await env.DB.prepare('ALTER TABLE merchants ADD COLUMN skin INTEGER NOT NULL DEFAULT 1').run()
    skinColumnReady = true
    return true
  } catch (err) {
    console.error('Falha ao preparar a coluna de estilo:', err)
    return false
  }
}

async function merchantStoreGet(request, env) {
  const session = await readMerchantSession(request, env)
  if (!session) return error('Não autorizado', 401)
  const skinOk = await ensureSkinColumn(env)
  const row = await env.DB.prepare(`
    SELECT business_name, slug, category, theme${skinOk ? ', skin' : ''}, delivery_time, opening_days, opening_hours, phone, cep, city, state, trial_ends_at, status
    FROM merchants WHERE id = ?
  `).bind(session.mid).first()
  if (!row || row.status === 'suspended' || row.status === 'cancelled') return error('Não autorizado', 401)
  return json({
    store: {
      businessName: row.business_name || '',
      slug: row.slug || '',
      category: row.category || '',
      layout: layoutToName(row.theme),
      skin: skinToName(row.skin),
      coverUrl: await readCoverUrl(env, session.mid),
      deliveryTime: row.delivery_time || '',
      openingDays: row.opening_days || '',
      openingHours: row.opening_hours || '',
      phone: row.phone || '',
      cep: row.cep || '',
      city: row.city || '',
      state: row.state || '',
      trialEndsAt: row.trial_ends_at,
    },
    options: { categories: STORE_CATEGORIES, layouts: STORE_LAYOUTS, skins: STORE_SKINS },
  })
}

async function merchantStoreSave(request, env) {
  if (!sameOrigin(request)) return error('Origem não autorizada', 403)
  const session = await readMerchantSession(request, env)
  if (!session) return error('Não autorizado', 401)
  let body
  try { body = await readJson(request, 8_192) } catch { return error('Solicitação inválida') }
  const businessName = cleanString(body?.businessName, 120)
  const category = cleanString(body?.category, 40)
  const layout = cleanString(body?.layout, 40)
  const skin = cleanString(body?.skin, 40)
  const deliveryTime = cleanString(body?.deliveryTime, 40)
  const openingDays = cleanString(body?.openingDays, 80)
  const openingHours = cleanString(body?.openingHours, 80)
  const phone = String(body?.phone ?? '').replace(/\D/g, '')
  const cep = String(body?.cep ?? '').replace(/\D/g, '')
  const slug = cleanString(body?.slug, 60).toLowerCase()
  if (!businessName) return error('Informe o nome da loja', 422)
  if (category && !STORE_CATEGORIES.includes(category)) return error('Escolha um tipo de comida da lista', 422)
  if (layout && !STORE_LAYOUTS.includes(layout)) return error('Escolha uma estrutura da lista', 422)
  if (skin && !STORE_SKINS.includes(skin)) return error('Escolha um estilo da lista', 422)
  if (!/^\d{10,11}$/.test(phone)) return error('Informe o WhatsApp com DDD, só números (10 ou 11 dígitos)', 422)
  if (!/^\d{8}$/.test(cep)) return error('Informe o CEP com 8 números', 422)
  if (slug) {
    const problem = slugProblem(slug)
    if (problem) return error(problem, 422)
    const current = await env.DB.prepare('SELECT slug FROM merchants WHERE id = ?').bind(session.mid).first()
    if (current && current.slug !== slug) {
      const taken = await env.DB.prepare('SELECT 1 AS taken FROM merchants WHERE slug = ? AND id != ?').bind(slug, session.mid).first()
      if (taken) return error('Esse endereço já está em uso por outra loja. Escolha outro', 409)
      try { await env.DB.prepare('UPDATE merchants SET slug = ? WHERE id = ?').bind(slug, session.mid).run() } catch (err) {
        if (String(err).toLowerCase().includes('unique')) return error('Esse endereço já está em uso por outra loja. Escolha outro', 409)
        console.error('Falha ao trocar o endereço da loja:', err)
        return error('Não foi possível salvar. Tente de novo em instantes', 500)
      }
    }
  }
  try {
    const skinOk = await ensureSkinColumn(env)
    await env.DB.prepare(`
      UPDATE merchants
      SET business_name = ?, category = ?, theme = ?, ${skinOk ? 'skin = ?,' : ''} delivery_time = ?, opening_days = ?, opening_hours = ?,
          phone = ?, cep = ?, updated_at = CURRENT_TIMESTAMP
      WHERE id = ?
    `).bind(businessName, category || null, layoutToNumber(layout), ...(skinOk ? [skinToNumber(skin)] : []), deliveryTime || null, openingDays || null, openingHours || null, phone, cep, session.mid).run()
    if (typeof body?.coverUrl === 'string') {
      try { await env.DB.prepare('UPDATE merchants SET cover_url = ? WHERE id = ?').bind(validCoverUrl(body.coverUrl) || null, session.mid).run() } catch (err) { console.error('Falha ao salvar a capa da loja:', err) }
    }
    return json({ ok: true })
  } catch (err) {
    console.error('Falha ao salvar dados da loja:', err)
    return error('Não foi possível salvar. Tente de novo em instantes', 500)
  }
}

// Capa da loja: só aceita as fotos de capa que já estão no projeto (/img/capas/nome.webp)
function validCoverUrl(value) {
  const v = String(value ?? '').trim()
  return /^\/img\/capas\/[a-z0-9-]{3,40}\.webp$/.test(v) && !v.includes('-mini') ? v : ''
}

async function readCoverUrl(env, merchantId) {
  try {
    const r = await env.DB.prepare('SELECT cover_url FROM merchants WHERE id = ?').bind(merchantId).first()
    return validCoverUrl(r?.cover_url)
  } catch { return '' }
}

function parsePriceToCents(value) {
  const text = String(value ?? '').trim().replace(/[R$\s]/g, '').replace(/\.(?=\d{3}(\D|$))/g, '').replace(',', '.')
  if (!/^\d+(\.\d{1,2})?$/.test(text)) return null
  const cents = Math.round(Number(text) * 100)
  return cents > 0 && cents <= 10_000_000 ? cents : null
}

// Meia-noite de Brasília (UTC-3, sem horário de verão) no formato do banco.
function rangeStart(range) {
  const offset = -3 * 3600 * 1000
  const localMidnight = Math.floor((Date.now() + offset) / 86_400_000) * 86_400_000 - offset
  const days = range === '30d' ? 29 : range === '7d' ? 6 : 0
  return new Date(localMidnight - days * 86_400_000).toISOString().slice(0, 19).replace('T', ' ')
}

async function requireMerchant(request, env) {
  const session = await readMerchantSession(request, env)
  if (!session) return { response: error('Não autorizado', 401) }
  const merchant = await env.DB.prepare('SELECT id, business_name, slug, phone, status, category FROM merchants WHERE id = ?').bind(session.mid).first()
  if (!merchant || merchant.status === 'suspended' || merchant.status === 'cancelled') return { response: error('Não autorizado', 401) }
  return { merchant }
}

// ===== Fotos dos produtos (guardadas no D1 como BLOB; a foto já chega reduzida pelo painel) =====
const MAX_PHOTOS = 32          // fotos ativas por loja
const MAX_PHOTO_SWAPS = 12      // trocas (ou remoções) por mês por loja
const MAX_PHOTO_BYTES = 200_000
let photoSchemaReady = false

// Cria no banco só as colunas de foto que faltam em menu_items (as trocas usam a tabela merchant_photo_swaps, que já existe)
async function ensurePhotoSchema(env) {
  if (photoSchemaReady) return true
  try {
    const { results } = await env.DB.prepare('PRAGMA table_info(menu_items)').all()
    const have = new Set((results || []).map((c) => c.name))
    for (const [col, type] of [['image_blob', 'BLOB'], ['image_mime', 'TEXT'], ['image_updated_at', 'TEXT']]) {
      if (!have.has(col)) await env.DB.prepare(`ALTER TABLE menu_items ADD COLUMN ${col} ${type}`).run()
    }
    photoSchemaReady = true
    return true
  } catch (err) {
    console.error('Falha ao preparar o banco para fotos:', err)
    return false
  }
}

function imageKind(bytes) {
  if (bytes.length > 3 && bytes[0] === 0xFF && bytes[1] === 0xD8 && bytes[2] === 0xFF) return 'image/jpeg'
  if (bytes.length > 4 && bytes[0] === 0x89 && bytes[1] === 0x50 && bytes[2] === 0x4E && bytes[3] === 0x47) return 'image/png'
  if (bytes.length > 12 && bytes[0] === 0x52 && bytes[1] === 0x49 && bytes[2] === 0x46 && bytes[3] === 0x46 && bytes[8] === 0x57 && bytes[9] === 0x45 && bytes[10] === 0x42 && bytes[11] === 0x50) return 'image/webp'
  return ''
}

async function photoStats(env, merchantId) {
  const month = new Date().toISOString().slice(0, 7)
  const used = await env.DB.prepare('SELECT COUNT(*) AS n FROM menu_items WHERE merchant_id = ? AND image_blob IS NOT NULL').bind(merchantId).first()
  const q = await env.DB.prepare('SELECT swaps FROM merchant_photo_swaps WHERE merchant_id = ? AND month = ?').bind(merchantId, month).first()
  return { used: Number(used?.n || 0), limit: MAX_PHOTOS, swapsUsed: Number(q?.swaps || 0), swapsLimit: MAX_PHOTO_SWAPS }
}

const countSwapSql = `
  INSERT INTO merchant_photo_swaps (merchant_id, month, swaps) VALUES (?, ?, 1)
  ON CONFLICT(merchant_id, month) DO UPDATE SET swaps = swaps + 1`

async function merchantPhotoSave(request, env, url) {
  if (!sameOrigin(request)) return error('Origem não autorizada', 403)
  const auth = await requireMerchant(request, env)
  if (auth.response) return auth.response
  const id = Number(url.searchParams.get('id'))
  if (!Number.isInteger(id) || id < 1) return error('Produto inválido', 422)
  if (Number(request.headers.get('content-length') || 0) > MAX_PHOTO_BYTES) return error('Foto muito grande. Tente outra', 413)
  const buf = await request.arrayBuffer()
  if (!buf.byteLength || buf.byteLength > MAX_PHOTO_BYTES) return error('Foto muito grande. Tente outra', 413)
  const bytes = new Uint8Array(buf)
  const mime = imageKind(bytes)
  if (!mime) return error('Envie uma foto JPG, PNG ou WebP', 415)
  if (!await ensurePhotoSchema(env)) return error('Não foi possível preparar as fotos. Tente de novo em instantes', 500)
  const item = await env.DB.prepare('SELECT id, (image_blob IS NOT NULL) AS has FROM menu_items WHERE id = ? AND merchant_id = ?').bind(id, auth.merchant.id).first()
  if (!item) return error('Produto não encontrado', 404)
  const stats = await photoStats(env, auth.merchant.id)
  const replacing = Boolean(item.has)
  if (!replacing && stats.used >= MAX_PHOTOS) return error(`Sua loja já tem ${MAX_PHOTOS} fotos, que é o limite. Tire uma foto de outro produto para colocar esta`, 422)
  if (replacing && stats.swapsUsed >= MAX_PHOTO_SWAPS) return error(`Você já trocou ${MAX_PHOTO_SWAPS} fotos neste mês. Novas trocas só no mês que vem`, 422)
  try {
    const statements = [env.DB.prepare('UPDATE menu_items SET image_blob = ?, image_mime = ?, image_updated_at = CURRENT_TIMESTAMP WHERE id = ? AND merchant_id = ?').bind(buf, mime, id, auth.merchant.id)]
    if (replacing) statements.push(env.DB.prepare(countSwapSql).bind(auth.merchant.id, new Date().toISOString().slice(0, 7)))
    await env.DB.batch(statements)
    return json({ ok: true, photos: await photoStats(env, auth.merchant.id) })
  } catch (err) {
    console.error('Falha ao salvar foto:', err)
    return error('Não foi possível salvar a foto', 500)
  }
}

async function merchantPhotoDelete(request, env) {
  if (!sameOrigin(request)) return error('Origem não autorizada', 403)
  const auth = await requireMerchant(request, env)
  if (auth.response) return auth.response
  let body
  try { body = await readJson(request, 1_024) } catch { return error('Solicitação inválida') }
  const id = Number(body?.id)
  if (!Number.isInteger(id) || id < 1) return error('Produto inválido', 422)
  if (!await ensurePhotoSchema(env)) return error('Não foi possível preparar as fotos. Tente de novo em instantes', 500)
  const item = await env.DB.prepare('SELECT (image_blob IS NOT NULL) AS has FROM menu_items WHERE id = ? AND merchant_id = ?').bind(id, auth.merchant.id).first()
  if (!item) return error('Produto não encontrado', 404)
  if (!item.has) return json({ ok: true, photos: await photoStats(env, auth.merchant.id) })
  const stats = await photoStats(env, auth.merchant.id)
  if (stats.swapsUsed >= MAX_PHOTO_SWAPS) return error(`Você já usou as ${MAX_PHOTO_SWAPS} trocas deste mês. Tente de novo no mês que vem`, 422)
  try {
    await env.DB.batch([
      env.DB.prepare('UPDATE menu_items SET image_blob = NULL, image_mime = NULL, image_updated_at = NULL WHERE id = ? AND merchant_id = ?').bind(id, auth.merchant.id),
      env.DB.prepare(countSwapSql).bind(auth.merchant.id, new Date().toISOString().slice(0, 7)),
    ])
    return json({ ok: true, photos: await photoStats(env, auth.merchant.id) })
  } catch (err) {
    console.error('Falha ao remover foto:', err)
    return error('Não foi possível remover a foto', 500)
  }
}

async function publicPhoto(env, id) {
  if (!await ensurePhotoSchema(env)) return error('Foto não encontrada', 404)
  const row = await env.DB.prepare(`
    SELECT p.image_blob, p.image_mime FROM menu_items p JOIN merchants m ON m.id = p.merchant_id
    WHERE p.id = ? AND m.status = 'active' AND p.image_blob IS NOT NULL
  `).bind(id).first()
  if (!row) return error('Foto não encontrada', 404)
  return new Response(new Uint8Array(row.image_blob), {
    headers: { 'content-type': row.image_mime, 'cache-control': 'public, max-age=86400', 'x-content-type-options': 'nosniff' },
  })
}

async function merchantMenuList(request, env) {
  const auth = await requireMerchant(request, env)
  if (auth.response) return auth.response
  const photosOk = await ensurePhotoSchema(env)
  const { results } = await env.DB.prepare(`
    SELECT id, name, description, category, price_cents, available${photosOk ? ', (image_blob IS NOT NULL) AS has_photo, image_updated_at' : ''} FROM menu_items
    WHERE merchant_id = ? ORDER BY category, name LIMIT 300
  `).bind(auth.merchant.id).all()
  return json({ items: results, categories: menuCategoriesFor(auth.merchant.category), photos: photosOk ? await photoStats(env, auth.merchant.id) : null })
}

async function merchantMenuSave(request, env) {
  if (!sameOrigin(request)) return error('Origem não autorizada', 403)
  const auth = await requireMerchant(request, env)
  if (auth.response) return auth.response
  let body
  try { body = await readJson(request, 4_096) } catch { return error('Solicitação inválida') }
  const id = body?.id == null || body.id === '' ? null : Number(body.id)
  const name = cleanString(body?.name, 80)
  const description = cleanString(body?.description, 200)
  const category = cleanString(body?.category, 40)
  const priceCents = parsePriceToCents(body?.price)
  if (id !== null && (!Number.isInteger(id) || id < 1)) return error('Produto inválido', 422)
  if (!name) return error('Informe o nome do produto', 422)
  if (!/^[\p{L}\p{N} \/&().,-]{2,40}$/u.test(category)) return error('Escolha uma categoria da lista ou digite um nome de 2 a 40 letras', 422)
  if (priceCents === null) return error('Informe um preço válido, por exemplo 12,50', 422)
  try {
    if (id !== null) {
      const res = await env.DB.prepare(`
        UPDATE menu_items SET name = ?, description = ?, category = ?, price_cents = ?, updated_at = CURRENT_TIMESTAMP
        WHERE id = ? AND merchant_id = ?
      `).bind(name, description || null, category, priceCents, id, auth.merchant.id).run()
      if (!res.meta?.changes) return error('Produto não encontrado', 404)
      return json({ ok: true, id })
    }
    const count = await env.DB.prepare('SELECT COUNT(*) AS n FROM menu_items WHERE merchant_id = ?').bind(auth.merchant.id).first()
    if (Number(count?.n || 0) >= MAX_MENU_ITEMS) return error(`O cardápio chegou ao limite de ${MAX_MENU_ITEMS} produtos`, 422)
    const res = await env.DB.prepare(`
      INSERT INTO menu_items (merchant_id, name, description, category, price_cents) VALUES (?, ?, ?, ?, ?)
    `).bind(auth.merchant.id, name, description || null, category, priceCents).run()
    return json({ ok: true, id: res.meta.last_row_id }, 201)
  } catch (err) {
    console.error('Falha ao salvar produto:', err)
    return error('Não foi possível salvar o produto', 500)
  }
}

async function merchantMenuToggle(request, env) {
  if (!sameOrigin(request)) return error('Origem não autorizada', 403)
  const auth = await requireMerchant(request, env)
  if (auth.response) return auth.response
  let body
  try { body = await readJson(request, 1_024) } catch { return error('Solicitação inválida') }
  const id = Number(body?.id)
  if (!Number.isInteger(id) || id < 1 || typeof body?.available !== 'boolean') return error('Solicitação inválida', 422)
  const res = await env.DB.prepare('UPDATE menu_items SET available = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ? AND merchant_id = ?')
    .bind(body.available ? 1 : 0, id, auth.merchant.id).run()
  if (!res.meta?.changes) return error('Produto não encontrado', 404)
  return json({ ok: true })
}

async function merchantMenuDelete(request, env) {
  if (!sameOrigin(request)) return error('Origem não autorizada', 403)
  const auth = await requireMerchant(request, env)
  if (auth.response) return auth.response
  let body
  try { body = await readJson(request, 1_024) } catch { return error('Solicitação inválida') }
  const id = Number(body?.id)
  if (!Number.isInteger(id) || id < 1) return error('Solicitação inválida', 422)
  try {
    const res = await env.DB.prepare('DELETE FROM menu_items WHERE id = ? AND merchant_id = ?').bind(id, auth.merchant.id).run()
    if (!res.meta?.changes) return error('Produto não encontrado', 404)
    return json({ ok: true })
  } catch (err) {
    if (/FOREIGN KEY/i.test(String(err?.message || err))) return error('Este produto já foi vendido e não pode ser excluído. Use "Pausar" para tirá-lo do cardápio', 409)
    console.error('Falha ao excluir produto:', err)
    return error('Não foi possível excluir o produto', 500)
  }
}

// Venda lançada pelo próprio lojista (balcão ou WhatsApp): já entra como entregue e paga.
async function merchantSale(request, env) {
  if (!sameOrigin(request)) return error('Origem não autorizada', 403)
  const auth = await requireMerchant(request, env)
  if (auth.response) return auth.response
  let body
  try { body = await readJson(request) } catch { return error('Solicitação inválida') }
  const paymentMethod = cleanString(body?.paymentMethod, 20)
  const source = body?.source === 'whatsapp' ? 'whatsapp' : 'balcao'
  if (!PAYMENT_METHODS.includes(paymentMethod)) return error('Escolha a forma de pagamento', 422)
  return placeOrder(env, {
    merchantId: auth.merchant.id, items: body?.items, source, paymentMethod, status: 'delivered', paid: true,
    customerName: cleanString(body?.customerName, 120) || (source === 'balcao' ? 'Balcão' : 'WhatsApp'),
    customerPhone: '-',
  })
}

async function merchantOrdersList(request, env, url) {
  const auth = await requireMerchant(request, env)
  if (auth.response) return auth.response
  await ensurePixSchema(env)
  const openOnly = url.searchParams.get('view') !== 'all'
  const where = `AND NOT (online_pay = 1 AND paid = 0) ` + (openOnly ? `AND status IN (${OPEN_STATUSES.map(() => '?').join(', ')})` : '')
  const { results: orders } = await env.DB.prepare(`
    SELECT id, customer_name, customer_phone, delivery_address, notes, total_cents, status, source, payment_method, paid, pay_choice, table_number, created_at
    FROM orders WHERE merchant_id = ? ${where} ORDER BY id DESC LIMIT 100
  `).bind(auth.merchant.id, ...(openOnly ? OPEN_STATUSES : [])).all()
  if (orders.length) {
    const ids = orders.map((o) => o.id)
    const { results: items } = await env.DB.prepare(`
      SELECT order_id, item_name, quantity, subtotal_cents FROM order_items WHERE order_id IN (${ids.map(() => '?').join(', ')})
    `).bind(...ids).all()
    const byOrder = new Map()
    for (const row of items) {
      if (!byOrder.has(row.order_id)) byOrder.set(row.order_id, [])
      byOrder.get(row.order_id).push({ name: row.item_name, quantity: row.quantity, subtotalCents: row.subtotal_cents })
    }
    for (const o of orders) o.items = byOrder.get(o.id) || []
  }
  return json({ orders })
}

async function merchantOrderUpdate(request, env) {
  if (!sameOrigin(request)) return error('Origem não autorizada', 403)
  const auth = await requireMerchant(request, env)
  if (auth.response) return auth.response
  let body
  try { body = await readJson(request, 1_024) } catch { return error('Solicitação inválida') }
  const id = Number(body?.id)
  if (!Number.isInteger(id) || id < 1) return error('Solicitação inválida', 422)
  const sets = []
  const params = []
  if (body.status !== undefined) {
    if (!ORDER_STATUSES.has(body.status)) return error('Status inválido', 422)
    sets.push('status = ?'); params.push(body.status)
  }
  if (body.paymentMethod !== undefined) {
    if (!PAYMENT_METHODS.includes(body.paymentMethod)) return error('Forma de pagamento inválida', 422)
    sets.push('payment_method = ?'); params.push(body.paymentMethod)
  }
  if (body.paid !== undefined) {
    if (typeof body.paid !== 'boolean') return error('Solicitação inválida', 422)
    sets.push('paid = ?'); params.push(body.paid ? 1 : 0)
  }
  if (!sets.length) return error('Nada para atualizar', 422)
  const res = await env.DB.prepare(`UPDATE orders SET ${sets.join(', ')}, updated_at = CURRENT_TIMESTAMP WHERE id = ? AND merchant_id = ?`)
    .bind(...params, id, auth.merchant.id).run()
  if (!res.meta?.changes) return error('Pedido não encontrado', 404)
  return json({ ok: true })
}

async function merchantSummary(request, env, url) {
  const auth = await requireMerchant(request, env)
  if (auth.response) return auth.response
  const range = ['today', '7d', '30d'].includes(url.searchParams.get('range')) ? url.searchParams.get('range') : 'today'
  const from = rangeStart(range)
  const mid = auth.merchant.id
  const totals = await env.DB.prepare(`
    SELECT COUNT(*) AS n, COALESCE(SUM(total_cents), 0) AS total,
           COALESCE(SUM(CASE WHEN paid = 1 THEN total_cents ELSE 0 END), 0) AS received
    FROM orders WHERE merchant_id = ? AND created_at >= ? AND status != 'cancelled' AND NOT (online_pay = 1 AND paid = 0)
  `).bind(mid, from).first()
  const cancelled = await env.DB.prepare(`SELECT COUNT(*) AS n FROM orders WHERE merchant_id = ? AND created_at >= ? AND status = 'cancelled'`).bind(mid, from).first()
  const byPayment = await env.DB.prepare(`
    SELECT COALESCE(payment_method, 'sem') AS key, COUNT(*) AS n, COALESCE(SUM(total_cents), 0) AS total
    FROM orders WHERE merchant_id = ? AND created_at >= ? AND status != 'cancelled' AND paid = 1 GROUP BY key
  `).bind(mid, from).all()
  const bySource = await env.DB.prepare(`
    SELECT source AS key, COUNT(*) AS n, COALESCE(SUM(total_cents), 0) AS total
    FROM orders WHERE merchant_id = ? AND created_at >= ? AND status != 'cancelled' AND NOT (online_pay = 1 AND paid = 0) GROUP BY source
  `).bind(mid, from).all()
  const top = await env.DB.prepare(`
    SELECT oi.item_name AS name, SUM(oi.quantity) AS quantity, SUM(oi.subtotal_cents) AS total
    FROM order_items oi JOIN orders o ON o.id = oi.order_id
    WHERE o.merchant_id = ? AND o.created_at >= ? AND o.status != 'cancelled' AND NOT (o.online_pay = 1 AND o.paid = 0)
    GROUP BY oi.item_name ORDER BY quantity DESC, total DESC LIMIT 5
  `).bind(mid, from).all()
  const n = Number(totals?.n || 0)
  const total = Number(totals?.total || 0)
  return json({
    range, from, orders: n, totalCents: total, receivedCents: Number(totals?.received || 0),
    toReceiveCents: total - Number(totals?.received || 0), averageTicketCents: n ? Math.round(total / n) : 0,
    cancelled: Number(cancelled?.n || 0),
    byPayment: byPayment.results.map((r) => ({ key: r.key, orders: r.n, totalCents: r.total })),
    bySource: bySource.results.map((r) => ({ key: r.key, orders: r.n, totalCents: r.total })),
    top: top.results.map((r) => ({ name: r.name, quantity: r.quantity, totalCents: r.total })),
  })
}

// ---- Vitrine pública da loja (o cliente final não precisa de login) ----
async function publicStore(url, env) {
  const slug = cleanString(url.searchParams.get('slug'), 80).toLowerCase()
  if (!/^[a-z0-9-]+$/.test(slug)) return error('Loja não encontrada', 404)
  await ensurePixSchema(env)
  const skinOk = await ensureSkinColumn(env)
  const m = await env.DB.prepare(`
    SELECT id, business_name, category, theme${skinOk ? ', skin' : ''}, delivery_time, opening_days, opening_hours, phone, city, state, status, table_count
    FROM merchants WHERE slug = ?
  `).bind(slug).first()
  if (!m || m.status !== 'active') return error('Loja não encontrada', 404)
  const photosOk = await ensurePhotoSchema(env)
  const { results } = await env.DB.prepare(`
    SELECT id, name, description, category, price_cents${photosOk ? ', (image_blob IS NOT NULL) AS has_photo, image_updated_at' : ''} FROM menu_items
    WHERE merchant_id = ? AND available = 1 ORDER BY category, name LIMIT 300
  `).bind(m.id).all()
  let onlinePayment = false
  try { onlinePayment = !!(await env.DB.prepare('SELECT 1 AS ok FROM merchant_mp WHERE merchant_id = ?').bind(m.id).first()) } catch { /* tabela ainda não criada */ }
  let pixDirect = false
  try {
    await ensurePixSchema(env)
    pixDirect = !!(await env.DB.prepare("SELECT 1 AS ok FROM merchants WHERE id = ? AND pix_key IS NOT NULL AND pix_key != ''").bind(m.id).first())
  } catch { /* coluna ainda não criada */ }
  return json({
    store: {
      name: m.business_name, category: m.category || '', layout: layoutToName(m.theme), skin: skinToName(m.skin), deliveryTime: m.delivery_time || '',
      openingDays: m.opening_days || '', openingHours: m.opening_hours || '', whatsapp: m.phone || '', city: m.city, state: m.state,
      onlinePayment, pixDirect, tableCount: Number(m.table_count || 0),
      coverUrl: await readCoverUrl(env, m.id),
    },
    items: results,
  })
}

async function publicOrder(request, env) {
  let body
  try { body = await readJson(request) } catch (err) {
    return err.message === 'PAYLOAD_TOO_LARGE' ? error('Pedido muito grande', 413) : error('JSON inválido')
  }
  if (body?.website) return json({ id: 0, totalCents: 0, status: 'pending' }, 201) // campo-isca: robôs preenchem, pessoas não
  const slug = cleanString(body?.slug, 80).toLowerCase()
  // Pedido feito pelo QR code da mesa: não precisa de endereço, e nome e WhatsApp são opcionais
  const mesaRaw = body?.mesa
  const isMesa = mesaRaw !== undefined && mesaRaw !== null && mesaRaw !== ''
  const mesa = isMesa ? Number(mesaRaw) : 0
  if (isMesa && (!Number.isInteger(mesa) || mesa < 1 || mesa > MAX_TABLES)) return error('Mesa inválida', 422)
  const customerName = cleanString(body?.customerName, 120) || (isMesa ? `Mesa ${mesa}` : '')
  const customerPhone = String(body?.customerPhone ?? '').replace(/\D/g, '')
  const address = cleanString(body?.deliveryAddress, 300)
  const notes = cleanString(body?.notes, 300)
  if (!/^[a-z0-9-]+$/.test(slug)) return error('Loja não encontrada', 404)
  if (!customerName) return error('Informe o seu nome', 422)
  if ((!isMesa || customerPhone) && !/^\d{10,11}$/.test(customerPhone)) return error('Informe o seu WhatsApp com DDD', 422)
  const fulfillment = isMesa ? 'mesa' : (body?.fulfillment === 'retirada' ? 'retirada' : 'entrega')
  if (fulfillment === 'entrega' && !address) return error('Informe o endereço de entrega', 422)
  await ensurePixSchema(env)
  const m = await env.DB.prepare('SELECT id, status, business_name, city, pix_key, table_count FROM merchants WHERE slug = ?').bind(slug).first()
  if (!m || m.status !== 'active') return error('Loja não encontrada', 404)
  if (isMesa && mesa > Number(m.table_count || 0)) return error('Esta mesa não existe nesta loja', 422)
  let payChoice = PAY_CHOICES.includes(body?.payChoice) ? body.payChoice : (body?.payOnline === true ? 'mp' : '')
  if (isMesa && payChoice.startsWith('entrega_')) payChoice = 'mesa_balcao'
  if (!isMesa && payChoice === 'mesa_balcao') return error('Forma de pagamento inválida', 422)
  const payOnline = payChoice === 'mp'
  if (payChoice === 'pix' && !m.pix_key) return error('Esta loja ainda não aceita Pix direto. Escolha outra forma de pagar', 409)
  let sellerToken = ''
  if (payOnline) {
    sellerToken = await merchantMpToken(env, m.id)
    if (!sellerToken) return error('Esta loja ainda não aceita pagamento online. Combine o pagamento pelo WhatsApp', 409)
  }
  const placed = await placeOrder(env, {
    merchantId: m.id, customerName, customerPhone: customerPhone || '-', items: body?.items, source: 'site',
    deliveryAddress: fulfillment === 'entrega' ? address : null,
    notes: [fulfillment === 'retirada' ? 'Retirada na loja' : '', notes].filter(Boolean).join(' — '),
  })
  if (placed.status !== 201) return placed
  const order = await placed.json()
  if (isMesa) {
    try { await env.DB.prepare('UPDATE orders SET table_number = ? WHERE id = ?').bind(mesa, order.id).run() } catch (err) { console.error('Falha ao guardar a mesa do pedido:', order.id, err) }
  }
  if (payChoice) {
    try { await env.DB.prepare('UPDATE orders SET pay_choice = ? WHERE id = ?').bind(payChoice, order.id).run() } catch (err) { console.error('Falha ao guardar a forma de pagamento do pedido:', order.id, err) }
  }
  if (payOnline) return await startOrderPayment(env, new URL(request.url), m, slug, order, sellerToken)
  if (payChoice === 'pix') return json({ ...order, pixCode: buildPixCode(m.pix_key, m.business_name, m.city, order.totalCents) }, 201)
  return json(order, 201)
}

async function getMenu(url, env) {
  const merchantId = Number(url.searchParams.get('merchant_id') ?? url.searchParams.get('merchantId'))
  const category = cleanString(url.searchParams.get('category'), 80)
  const search = cleanString(url.searchParams.get('search'), 100).toLowerCase()
  const limit = Math.min(Math.max(Number(url.searchParams.get('limit') ?? 20) || 20, 1), 50)
  const offset = Math.max(Number(url.searchParams.get('offset') ?? 0) || 0, 0)
  const conditions = ['available = 1']
  const params = []
  if (Number.isInteger(merchantId) && merchantId > 0) { conditions.push('merchant_id = ?'); params.push(merchantId) }
  if (category) { conditions.push('category = ?'); params.push(category) }
  if (search) { conditions.push('(LOWER(name) LIKE ? OR LOWER(description) LIKE ?)'); params.push(`%${search}%`, `%${search}%`) }
  const where = conditions.join(' AND ')
  const totalRow = await env.DB.prepare(`SELECT COUNT(*) AS total FROM menu_items WHERE ${where}`).bind(...params).first()
  const result = await env.DB.prepare(`
    SELECT id, merchant_id, name, description, category, price_cents, image_url, available
    FROM menu_items WHERE ${where} ORDER BY id DESC LIMIT ? OFFSET ?
  `).bind(...params, limit, offset).all()
  return json({ items: result.results, total: Number(totalRow?.total || 0), limit, offset })
}

// Endereço curto da loja (ex.: microfoodbr.../lanche-maria). Estes nomes não podem ser usados por lojas.
const RESERVED_SLUGS = new Set(['admin', 'api', 'painel', 'entrar', 'sair', 'loja', 'lojas', 'l', 'img', 'fornecedor', 'fornecedores', 'mural', 'pagamento', 'teste-lojista', 'index', 'login', 'cadastro', 'cadastrar', 'suporte', 'ajuda', 'termos', 'privacidade', 'www', 'app', 'static', 'assets', 'public', 'motoca', 'motocas', 'pedidos', 'cardapio', 'caixa', 'vendas', 'robots', 'sitemap', 'favicon', 'health', 'status', 'webhook', 'checkout', 'microfoodbr', 'microfood', 'contato', 'planos', 'preco', 'precos'])
const SLUG_MIN = 3
const SLUG_MAX = 30

function slugProblem(slug) {
  if (slug.length < SLUG_MIN || slug.length > SLUG_MAX) return `O endereço da loja precisa ter de ${SLUG_MIN} a ${SLUG_MAX} letras ou números`
  if (!/^[a-z0-9]+(-[a-z0-9]+)*$/.test(slug)) return 'Use só letras minúsculas, números e hífen (sem acentos, espaços ou hífen no começo ou no fim)'
  if (RESERVED_SLUGS.has(slug)) return 'Esse endereço é reservado. Escolha outro'
  return ''
}

function slugFromName(name) {
  let base = String(name).toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g, '').replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '')
  // Endereço curto e comercial: tira palavras de ligação, mantém até 3 palavras e no máximo 20 letras
  const ligacao = new Set(['de', 'do', 'da', 'dos', 'das', 'e', 'o', 'a', 'os', 'as', 'no', 'na', 'em', 'para', 'por', 'com'])
  const palavras = base.split('-').filter(Boolean)
  const uteis = palavras.filter((p) => !ligacao.has(p))
  base = ''
  for (const p of (uteis.length ? uteis : palavras).slice(0, 3)) {
    const next = base ? `${base}-${p}` : p
    if (next.length > 20) { if (!base) base = p.slice(0, 20); break }
    base = next
  }
  if (base.length < SLUG_MIN || RESERVED_SLUGS.has(base)) base = `${base || 'minha'}-loja`
  return base
}

async function pickFreeSlug(env, name) {
  const base = slugFromName(name)
  for (let n = 1; n <= 50; n++) {
    const candidate = n === 1 ? base : `${base}-${n}`
    const taken = await env.DB.prepare('SELECT 1 AS taken FROM merchants WHERE slug = ?').bind(candidate).first()
    if (!taken) return candidate
  }
  return `${base}-${crypto.randomUUID().slice(0, 6)}`
}

const PASSWORD_MIN_LENGTH = 6
const PASSWORD_MAX_LENGTH = 100
const PASSWORD_ITERATIONS = 100000

// Embaralha a senha (PBKDF2-SHA256). Formato: pbkdf2-sha256$iteracoes$sal$hash
// O mesmo formato é conferido no login do lojista.
async function hashPassword(password) {
  const saltBytes = crypto.getRandomValues(new Uint8Array(16))
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveBits'])
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', salt: saltBytes, iterations: PASSWORD_ITERATIONS, hash: 'SHA-256' }, key, 256)
  let hashText = ''
  for (const byte of new Uint8Array(bits)) hashText += String.fromCharCode(byte)
  return `pbkdf2-sha256$${PASSWORD_ITERATIONS}$${toBase64Url(saltBytes)}$${btoa(hashText)}`
}

async function createMerchant(request, env) {
  let body
  try { body = await readJson(request) } catch (err) {
    return err.message === 'PAYLOAD_TOO_LARGE' ? error('Cadastro muito grande', 413) : error('JSON inválido')
  }
  if (cleanString(body?.website, 200) || cleanString(body?.__hp_mf, 200)) return error('Não foi possível concluir o cadastro')
  const businessName = cleanString(body?.businessName, 120)
  const ownerName = cleanString(body?.ownerName, 120)
  const email = cleanString(body?.email, 254).toLowerCase()
  const phone = String(body?.phone ?? '').replace(/\D/g, '')
  const password = typeof body?.password === 'string' ? body.password : ''
  const passwordConfirm = typeof body?.passwordConfirm === 'string' ? body.passwordConfirm : ''
  const city = cleanString(body?.city, 100)
  const state = cleanString(body?.state, 2).toUpperCase()
  if (!businessName || !ownerName || !email || !city || !state) return error('Preencha os campos obrigatórios', 422)
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return error('E-mail inválido', 422)
  if (!/^[A-Z]{2}$/.test(state)) return error('Informe uma UF válida com duas letras', 422)
  if (!/^\d{10,11}$/.test(phone)) return error('Informe o telefone com DDD, só números (10 ou 11 dígitos)', 422)
  if (password.length < PASSWORD_MIN_LENGTH) return error(`A senha precisa ter pelo menos ${PASSWORD_MIN_LENGTH} caracteres`, 422)
  if (password.length > PASSWORD_MAX_LENGTH) return error('A senha é muito longa', 422)
  if (password !== passwordConfirm) return error('As senhas não são iguais', 422)

  const trialEndsAt = new Date(Date.now() + 7 * 86_400_000).toISOString()
  const slug = await pickFreeSlug(env, businessName)
  let merchantId
  try {
    const inserted = await env.DB.prepare(`
      INSERT INTO merchants (business_name, owner_name, email, phone, city, state, slug, trial_ends_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    `).bind(businessName, ownerName, email, phone || null, city, state, slug, trialEndsAt).run()
    merchantId = inserted.meta.last_row_id
    await env.DB.prepare(`INSERT INTO subscriptions (merchant_id, trial_ends_at) VALUES (?, ?)`)
      .bind(merchantId, trialEndsAt).run()
    const passwordHash = await hashPassword(password)
    await env.DB.prepare(`INSERT INTO merchant_users (merchant_id, email, password_hash, role) VALUES (?, ?, ?, 'owner')`)
      .bind(merchantId, email, passwordHash).run()
    const loginHeaders = env.SESSION_SECRET
      ? { 'set-cookie': merchantCookie(await createMerchantSession(env.SESSION_SECRET, merchantId, email)) }
      : {}
    return json({ id: merchantId, slug, trialEndsAt }, 201, loginHeaders)
  } catch (err) {
    if (merchantId) {
      try { await env.DB.prepare('DELETE FROM merchants WHERE id = ?').bind(merchantId).run() } catch { /* best-effort cleanup */ }
    }
    if (String(err).toLowerCase().includes('slug')) return error('Outra loja acabou de usar esse nome. Tente de novo', 409)
    if (String(err).toLowerCase().includes('unique')) return error('Este e-mail já está cadastrado', 409)
    console.error('Falha ao criar cadastro de comerciante:', err)
    return error('Não foi possível concluir o cadastro', 500)
  }
}

async function listMerchants(request, env) {
  if (!await isAdmin(request, env)) return error('Não autorizado', 401)
  try {
    const { results } = await env.DB.prepare(`
      SELECT m.id, m.business_name, m.owner_name, m.email, m.phone, m.city, m.state,
             m.plan, m.status, m.trial_ends_at, m.next_billing_at,
             s.status AS subscription_status, s.amount_cents, s.trial_ends_at AS subscription_trial_ends_at,
             s.paid_until,
             (SELECT pe.status FROM payment_events pe WHERE pe.merchant_id = m.id ORDER BY pe.received_at DESC LIMIT 1) AS last_payment_status,
             (SELECT pe.received_at FROM payment_events pe WHERE pe.merchant_id = m.id ORDER BY pe.received_at DESC LIMIT 1) AS last_payment_at,
             (SELECT pe.amount_cents FROM payment_events pe WHERE pe.merchant_id = m.id ORDER BY pe.received_at DESC LIMIT 1) AS last_payment_cents
      FROM merchants m LEFT JOIN subscriptions s ON s.merchant_id = m.id
      ORDER BY m.created_at DESC LIMIT 500
    `).all()
    return json({ merchants: results })
  } catch (err) {
    console.error('Falha ao listar comerciantes:', err)
    return error('Não foi possível carregar os comerciantes', 500)
  }
}

async function adminSummary(env) {
  try {
    const now = new Date().toISOString()
    const subscriptionStats = await env.DB.prepare(`
      SELECT COUNT(DISTINCT m.id) AS total_merchants,
        SUM(CASE WHEN s.status = 'trial' AND COALESCE(s.trial_ends_at, m.trial_ends_at) >= ? THEN 1 ELSE 0 END) AS trials,
        SUM(CASE WHEN s.status = 'active' AND s.paid_until IS NOT NULL AND s.paid_until >= ? THEN 1 ELSE 0 END) AS paid_up,
        SUM(CASE WHEN s.status = 'past_due' OR (s.status = 'active' AND s.paid_until IS NOT NULL AND s.paid_until < ?) OR (s.status = 'trial' AND COALESCE(s.trial_ends_at, m.trial_ends_at) < ?) THEN 1 ELSE 0 END) AS overdue
      FROM merchants m LEFT JOIN subscriptions s ON s.merchant_id = m.id
    `).bind(now, now, now, now).first()
    const orderStats = await env.DB.prepare(`
      SELECT COUNT(*) AS total_orders,
        SUM(CASE WHEN status IN ('pending', 'confirmed', 'preparing', 'ready') THEN 1 ELSE 0 END) AS open_orders
      FROM orders
    `).first()
    return json({
      totalMerchants: Number(subscriptionStats?.total_merchants || 0),
      trials: Number(subscriptionStats?.trials || 0),
      paidUp: Number(subscriptionStats?.paid_up || 0),
      overdue: Number(subscriptionStats?.overdue || 0),
      totalOrders: Number(orderStats?.total_orders || 0),
      openOrders: Number(orderStats?.open_orders || 0),
    })
  } catch (err) {
    console.error('Falha ao carregar resumo administrativo:', err)
    return error('Não foi possível carregar o resumo', 500)
  }
}

async function adminOrders(url, env) {
  try {
    const limit = Math.min(Math.max(Number(url.searchParams.get('limit') || 25), 1), 50)
    const offset = Math.max(Number(url.searchParams.get('offset') || 0), 0)
    const q = cleanString(url.searchParams.get('q'), 100)
    const status = cleanString(url.searchParams.get('status'), 30)
    const conditions = []
    const params = []
    if (q) {
      conditions.push(`(o.customer_name LIKE ? OR o.customer_phone LIKE ? OR COALESCE(o.delivery_address, '') LIKE ? OR m.business_name LIKE ?)`)
      const like = `%${q}%`
      params.push(like, like, like, like)
    }
    if (status && ORDER_STATUSES.has(status)) { conditions.push('o.status = ?'); params.push(status) }
    const where = conditions.length ? `WHERE ${conditions.join(' AND ')}` : ''
    const from = `FROM orders o JOIN merchants m ON m.id = o.merchant_id ${where}`
    const totalRow = await env.DB.prepare(`SELECT COUNT(*) AS total ${from}`).bind(...params).first()
    const { results: orders } = await env.DB.prepare(`
      SELECT o.id, o.merchant_id, o.customer_name, o.customer_phone, o.delivery_address, o.notes,
             o.total_cents, o.status, o.created_at, m.business_name
      ${from} ORDER BY o.created_at DESC LIMIT ? OFFSET ?
    `).bind(...params, limit, offset).all()
    const ids = orders.map((order) => order.id)
    let items = []
    if (ids.length) {
      const placeholders = ids.map(() => '?').join(', ')
      const result = await env.DB.prepare(`
        SELECT order_id, menu_item_id, item_name, unit_price_cents, quantity, subtotal_cents
        FROM order_items WHERE order_id IN (${placeholders}) ORDER BY id
      `).bind(...ids).all()
      items = result.results
    }
    const byOrder = new Map()
    for (const item of items) {
      if (!byOrder.has(item.order_id)) byOrder.set(item.order_id, [])
      byOrder.get(item.order_id).push(item)
    }
    return json({ orders: orders.map((order) => ({ ...order, items: byOrder.get(order.id) || [] })), total: Number(totalRow?.total || 0), limit, offset })
  } catch (err) {
    console.error('Falha ao carregar pedidos administrativos:', err)
    return error('Não foi possível carregar os pedidos', 500)
  }
}

async function updateOrder(request, env, orderId) {
  if (!sameOrigin(request)) return error('Origem não autorizada', 403)
  let body
  try { body = await readJson(request, 4_096) } catch { return error('JSON inválido') }
  const status = body?.status
  if (!ORDER_STATUSES.has(status)) return error('Status de pedido inválido', 422)
  try {
    const result = await env.DB.prepare('UPDATE orders SET status = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?').bind(status, orderId).run()
    if (!result.meta?.changes) return error('Pedido não encontrado', 404)
    return json({ ok: true, id: orderId, status })
  } catch (err) {
    console.error('Falha ao atualizar pedido:', err)
    return error('Não foi possível atualizar o pedido', 500)
  }
}

async function recordManualPayment(request, env, merchantId) {
  if (!sameOrigin(request)) return error('Origem não autorizada', 403)
  let body
  try { body = await readJson(request, 8_192) } catch { return error('JSON inválido') }
  const paidUntil = cleanString(body?.paidUntil, 10)
  if (!/^\d{4}-\d{2}-\d{2}$/.test(paidUntil) || Number.isNaN(Date.parse(`${paidUntil}T00:00:00Z`))) {
    return error('Informe uma data válida de pagamento até', 422)
  }
  try {
    const subscription = await env.DB.prepare('SELECT amount_cents FROM subscriptions WHERE merchant_id = ?').bind(merchantId).first()
    if (!subscription) return error('Assinatura não encontrada para este comerciante', 404)
    const amountCents = body?.amountCents == null ? Number(subscription.amount_cents) : Number(body.amountCents)
    if (!Number.isSafeInteger(amountCents) || amountCents < 1 || amountCents > 100_000_000) return error('Valor inválido', 422)
    const reference = cleanString(body?.reference, 120)
    const note = cleanString(body?.note, 500)
    const externalId = `manual-${crypto.randomUUID()}`
    const payload = JSON.stringify({ method: 'manual', reference, note, paid_until: paidUntil })
    await env.DB.batch([
      env.DB.prepare(`UPDATE subscriptions SET status = 'active', paid_until = ?, updated_at = CURRENT_TIMESTAMP WHERE merchant_id = ?`).bind(paidUntil, merchantId),
      env.DB.prepare(`UPDATE merchants SET plan = 'monthly', status = 'active', next_billing_at = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?`).bind(paidUntil, merchantId),
      env.DB.prepare(`INSERT INTO payment_events (merchant_id, provider, external_id, status, amount_cents, payload) VALUES (?, 'manual', ?, 'paid', ?, ?)`).bind(merchantId, externalId, amountCents, payload),
    ])
    return json({ ok: true, merchantId, amountCents, paidUntil, reference })
  } catch (err) {
    console.error('Falha ao registrar pagamento manual:', err)
    return error('Não foi possível registrar o pagamento', 500)
  }
}

const MENU_CATEGORIES = ['Lanches', 'Pizzas', 'Porções', 'Marmitas', 'Açaí', 'Doces e sobremesas', 'Salgados', 'Bebidas', 'Combos', 'Outros']
// Categorias do produto por tipo de loja (o tipo é o campo "Tipo de comida" da loja). Tipo "Outro" ou vazio usa a lista geral acima.
const MENU_CATEGORIES_BY_STORE = {
  'Restaurante': ['Prato feito', 'Comercial', 'Individual', 'Marmita', 'Porções', 'Sobremesas', 'Bebidas'],
  'Marmita': ['Marmitas', 'Marmitex', 'Acompanhamentos', 'Bebidas'],
  'Lanches': ['Lanches', 'Combos', 'Porções', 'Bebidas'],
  'Hot dog': ['Hot dogs', 'Combos', 'Adicionais', 'Bebidas'],
  'Pizza': ['Pizzas salgadas', 'Pizzas doces', 'Combos', 'Bebidas'],
  'Espetaria / Churrasco': ['Espetos', 'Porções', 'Acompanhamentos', 'Bebidas'],
  'Bar': ['Porções', 'Petiscos', 'Drinks', 'Cervejas', 'Bebidas'],
  'Salgados': ['Salgados', 'Combos', 'Bebidas'],
  'Pastelaria': ['Pastéis salgados', 'Pastéis doces', 'Bebidas'],
  'Sorveteria': ['Sorvetes', 'Picolés', 'Casquinhas', 'Milk-shakes', 'Bebidas'],
  'Açaí': ['Açaí', 'Adicionais', 'Combos', 'Bebidas'],
  'Doceria': ['Bolos', 'Doces', 'Tortas', 'Sobremesas', 'Bebidas'],
}
function menuCategoriesFor(storeCategory) {
  return MENU_CATEGORIES_BY_STORE[storeCategory] || MENU_CATEGORIES
}
const OPEN_STATUSES = ['pending', 'confirmed', 'preparing', 'ready']
const PAYMENT_METHODS = ['dinheiro', 'pix', 'cartao']
const MAX_MENU_ITEMS = 200

// Cria o pedido e os itens. Os preços SEMPRE vêm do banco, nunca do navegador.
async function placeOrder(env, o) {
  const quantities = new Map()
  if (!Array.isArray(o.items) || o.items.length < 1 || o.items.length > 30) return error('Informe os itens do pedido')
  for (const row of o.items) {
    const id = Number(row?.menuItemId)
    const quantity = Number(row?.quantity)
    if (!Number.isInteger(id) || id < 1 || !Number.isInteger(quantity) || quantity < 1 || quantity > 20) return error('Produto ou quantidade inválida')
    quantities.set(id, (quantities.get(id) || 0) + quantity)
    if (quantities.get(id) > 20) return error('A quantidade máxima por produto é 20')
  }
  let orderId
  try {
    const ids = [...quantities.keys()]
    const placeholders = ids.map(() => '?').join(', ')
    const { results } = await env.DB.prepare(`
      SELECT id, merchant_id, name, price_cents FROM menu_items
      WHERE merchant_id = ? AND available = 1 AND id IN (${placeholders})
    `).bind(o.merchantId, ...ids).all()
    const catalog = new Map(results.map((item) => [item.id, item]))
    if (catalog.size !== ids.length) return error('Produto indisponível ou não encontrado', 422)
    let total = 0
    const lines = []
    for (const [id, quantity] of quantities) {
      const item = catalog.get(id)
      const subtotal = item.price_cents * quantity
      if (!Number.isSafeInteger(subtotal) || !Number.isSafeInteger(total + subtotal)) return error('Total do pedido inválido')
      total += subtotal
      lines.push({ item, quantity, subtotal })
    }
    if (total <= 0) return error('Pedido inválido')
    const status = o.status || 'pending'
    const inserted = await env.DB.prepare(`
      INSERT INTO orders (merchant_id, customer_name, customer_phone, delivery_address, notes, total_cents, status, source, payment_method, paid)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).bind(o.merchantId, o.customerName, o.customerPhone, o.deliveryAddress || null, o.notes || null, total, status, o.source || 'site', o.paymentMethod || null, o.paid ? 1 : 0).run()
    orderId = inserted.meta.last_row_id
    const statements = lines.map(({ item, quantity, subtotal }) => env.DB.prepare(`
      INSERT INTO order_items (order_id, menu_item_id, item_name, unit_price_cents, quantity, subtotal_cents)
      VALUES (?, ?, ?, ?, ?, ?)
    `).bind(orderId, item.id, item.name, item.price_cents, quantity, subtotal))
    await env.DB.batch(statements)
    return json({ id: orderId, totalCents: total, status }, 201)
  } catch (err) {
    if (orderId) {
      try { await env.DB.prepare('DELETE FROM orders WHERE id = ?').bind(orderId).run() } catch { /* best-effort cleanup */ }
    }
    console.error('Falha ao criar pedido:', err)
    return error('Não foi possível registrar o pedido. Se o problema continuar, fale com o suporte', 500)
  }
}

async function createOrder(request, env) {
  let body
  try { body = await readJson(request) } catch (err) {
    return err.message === 'PAYLOAD_TOO_LARGE' ? error('Pedido muito grande', 413) : error('JSON inválido')
  }
  const merchantId = Number(body?.merchantId)
  const customerName = cleanString(body?.customerName, 120)
  const customerPhone = cleanString(body?.customerPhone, 40)
  if (!Number.isInteger(merchantId) || merchantId < 1 || !customerName || !customerPhone) {
    return error('Informe comerciante, cliente, telefone e itens')
  }
  return placeOrder(env, {
    merchantId, customerName, customerPhone, items: body?.items,
    deliveryAddress: cleanString(body?.deliveryAddress, 500), notes: cleanString(body?.notes, 500), source: 'site',
  })
}

async function listOrders(request, env) {
  if (!await isAdmin(request, env)) return error('Não autorizado', 401)
  try {
    const { results } = await env.DB.prepare(`
      SELECT o.id, o.customer_name, o.customer_phone, o.total_cents, o.status,
             o.created_at, m.business_name
      FROM orders o JOIN merchants m ON m.id = o.merchant_id
      ORDER BY o.created_at DESC LIMIT 100
    `).all()
    return json({ orders: results })
  } catch (err) {
    console.error('Falha ao listar pedidos:', err)
    return error('Não foi possível carregar os pedidos', 500)
  }
}

const MP_API = 'https://api.mercadopago.com'
const SUBSCRIPTION_DAYS = 30

function mpToken(env) {
  return env.Access_Token || env.MP_ACCESS_TOKEN || ''
}

function hex(bytes) {
  return [...new Uint8Array(bytes)].map((b) => b.toString(16).padStart(2, '0')).join('')
}

async function validMpSignature(request, url, secret) {
  const header = request.headers.get('x-signature') || ''
  const parts = Object.fromEntries(header.split(',').map((part) => {
    const index = part.indexOf('=')
    return index < 0 ? ['', ''] : [part.slice(0, index).trim(), part.slice(index + 1).trim()]
  }))
  const ts = parts.ts
  const v1 = parts.v1
  if (!ts || !v1) return false
  const requestId = request.headers.get('x-request-id') || ''
  let dataId = url.searchParams.get('data.id') || ''
  if (/^[A-Za-z0-9]+$/.test(dataId)) dataId = dataId.toLowerCase()
  let manifest = ''
  if (dataId) manifest += `id:${dataId};`
  if (requestId) manifest += `request-id:${requestId};`
  manifest += `ts:${ts};`
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign'])
  const expected = hex(await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(manifest)))
  return secureEqual(expected, v1.toLowerCase())
}

async function createCheckout(request, env, url) {
  if (!sameOrigin(request)) return error('Origem não autorizada', 403)
  const token = mpToken(env)
  if (!token) return error('Pagamento online ainda não está configurado', 503)
  let body
  try { body = await readJson(request, 4_096) } catch { return error('JSON inválido') }
  const merchantId = Number(body?.merchantId)
  const email = cleanString(body?.email, 160).toLowerCase()
  if (!Number.isSafeInteger(merchantId) || merchantId < 1 || !email) return error('Dados inválidos', 422)

  const row = await env.DB.prepare(`
    SELECT m.id, m.business_name, m.email, s.amount_cents
    FROM merchants m JOIN subscriptions s ON s.merchant_id = m.id
    WHERE m.id = ?
  `).bind(merchantId).first()
  if (!row || String(row.email).toLowerCase() !== email) return error('Cadastro não encontrado', 404)

  const preference = {
    items: [{
      id: `assinatura-${row.id}`,
      title: 'Assinatura MicroFoodBR (30 dias)',
      quantity: 1,
      currency_id: 'BRL',
      unit_price: Number(row.amount_cents) / 100,
    }],
    payer: { email: row.email },
    external_reference: String(row.id),
    notification_url: `${url.origin}/api/mp/webhook`,
    back_urls: { success: url.origin, pending: url.origin, failure: url.origin },
    statement_descriptor: 'MICROFOODBR',
  }
  const response = await fetch(`${MP_API}/checkout/preferences`, {
    method: 'POST',
    headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
    body: JSON.stringify(preference),
  })
  const data = await response.json().catch(() => ({}))
  if (!response.ok || !data.init_point) {
    console.error('Mercado Pago recusou a criação do checkout:', response.status, JSON.stringify(data).slice(0, 500))
    return error('Não foi possível iniciar o pagamento agora', 502)
  }
  return json({ url: data.init_point })
}

function addDays(isoDate, days) {
  const date = new Date(`${isoDate}T00:00:00Z`)
  date.setUTCDate(date.getUTCDate() + days)
  return date.toISOString().slice(0, 10)
}

async function mpWebhook(request, env, url) {
  const secret = env.MP_WEBHOOK_SECRET
  const token = mpToken(env)
  if (!secret || !token) return error('Webhook não configurado', 503)
  if (!await validMpSignature(request, url, secret)) return error('Assinatura inválida', 401)

  let body = {}
  try { body = await readJson(request, 16_384) } catch { /* o id também vem na query */ }
  const type = url.searchParams.get('type') || url.searchParams.get('topic') || body?.type || body?.topic
  if (type !== 'payment') return json({ ok: true, ignored: type || 'sem tipo' })
  const paymentId = String(url.searchParams.get('data.id') || body?.data?.id || '').trim()
  if (!/^\d{1,20}$/.test(paymentId)) return error('Pagamento inválido', 422)

  const orderRef = url.searchParams.get('o')
  if (orderRef !== null) {
    if (!/^\d{1,12}$/.test(orderRef)) return error('Pedido inválido', 422)
    return await mpOrderWebhook(env, Number(orderRef), paymentId)
  }

  const response = await fetch(`${MP_API}/v1/payments/${paymentId}`, { headers: { authorization: `Bearer ${token}` } })
  if (!response.ok) {
    console.error('Falha ao consultar pagamento no Mercado Pago:', paymentId, response.status)
    return error('Não foi possível consultar o pagamento', 502)
  }
  const payment = await response.json()
  if (payment.status !== 'approved') return json({ ok: true, status: payment.status })

  const merchantId = Number(payment.external_reference)
  if (!Number.isSafeInteger(merchantId) || merchantId < 1) return json({ ok: true, ignored: 'sem referência de comerciante' })
  if (payment.currency_id !== 'BRL') return json({ ok: true, ignored: 'moeda diferente de BRL' })

  const subscription = await env.DB.prepare('SELECT amount_cents, paid_until FROM subscriptions WHERE merchant_id = ?').bind(merchantId).first()
  if (!subscription) return json({ ok: true, ignored: 'assinatura não encontrada' })
  const amountCents = Math.round(Number(payment.transaction_amount) * 100)
  if (!Number.isSafeInteger(amountCents) || amountCents < Number(subscription.amount_cents)) {
    console.error('Valor pago menor que a assinatura:', paymentId, amountCents, subscription.amount_cents)
    return json({ ok: true, ignored: 'valor menor que o da assinatura' })
  }

  const already = await env.DB.prepare('SELECT 1 AS found FROM payment_events WHERE external_id = ?').bind(paymentId).first()
  if (already) return json({ ok: true, duplicate: true })

  const today = new Date().toISOString().slice(0, 10)
  const base = subscription.paid_until && subscription.paid_until > today ? subscription.paid_until : today
  const paidUntil = addDays(base, SUBSCRIPTION_DAYS)
  const payload = JSON.stringify({ method: 'mercado_pago', payment_id: paymentId, payment_type: payment.payment_type_id, paid_until: paidUntil })
  try {
    await env.DB.batch([
      env.DB.prepare(`INSERT INTO payment_events (merchant_id, provider, external_id, status, amount_cents, payload) VALUES (?, 'mercado_pago', ?, 'paid', ?, ?)`).bind(merchantId, paymentId, amountCents, payload),
      env.DB.prepare(`UPDATE subscriptions SET status = 'active', paid_until = ?, mercado_pago_payment_id = ?, updated_at = CURRENT_TIMESTAMP WHERE merchant_id = ?`).bind(paidUntil, paymentId, merchantId),
      env.DB.prepare(`UPDATE merchants SET plan = 'monthly', status = 'active', next_billing_at = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?`).bind(paidUntil, merchantId),
    ])
  } catch (err) {
    if (String(err).toLowerCase().includes('unique')) return json({ ok: true, duplicate: true })
    console.error('Falha ao registrar pagamento do Mercado Pago:', err)
    return error('Não foi possível registrar o pagamento', 500)
  }
  return json({ ok: true, merchantId, paidUntil })
}

// ===== Pagamento online dos pedidos: cada lojista usa a PRÓPRIA conta do Mercado Pago =====
// O dinheiro cai direto na conta do lojista. Pix e cartão; boleto e lotérica ficam bloqueados.
const MP_AUTH_URL = 'https://auth.mercadopago.com.br/authorization'

function mpRedirectUri(url) {
  return `${url.origin}/api/mp/oauth/callback`
}

async function mpAesKey(env) {
  const raw = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(`mp-token:${env.SESSION_SECRET}`))
  return crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt'])
}

async function encryptText(env, text) {
  const iv = crypto.getRandomValues(new Uint8Array(12))
  const cipher = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, await mpAesKey(env), new TextEncoder().encode(text)))
  return `${toBase64Url(iv)}.${toBase64Url(cipher)}`
}

async function decryptText(env, value) {
  const [ivPart, dataPart] = String(value || '').split('.')
  if (!ivPart || !dataPart) return ''
  try {
    const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: fromBase64Url(ivPart) }, await mpAesKey(env), fromBase64Url(dataPart))
    return new TextDecoder().decode(plain)
  } catch {
    return ''
  }
}

async function saveMerchantMp(env, merchantId, data) {
  const expiresAt = new Date(Date.now() + Number(data.expires_in || 15552000) * 1000).toISOString()
  await env.DB.prepare(`
    INSERT INTO merchant_mp (merchant_id, mp_user_id, access_token_enc, refresh_token_enc, expires_at)
    VALUES (?, ?, ?, ?, ?)
    ON CONFLICT(merchant_id) DO UPDATE SET
      mp_user_id = COALESCE(excluded.mp_user_id, merchant_mp.mp_user_id),
      access_token_enc = excluded.access_token_enc,
      refresh_token_enc = COALESCE(excluded.refresh_token_enc, merchant_mp.refresh_token_enc),
      expires_at = excluded.expires_at,
      updated_at = CURRENT_TIMESTAMP
  `).bind(
    merchantId,
    data.user_id != null ? String(data.user_id) : null,
    await encryptText(env, data.access_token),
    data.refresh_token ? await encryptText(env, data.refresh_token) : null,
    expiresAt,
  ).run()
}

// Devolve o token de vendedor do lojista (renova sozinho quando falta pouco para vencer).
async function merchantMpToken(env, merchantId) {
  if (!env.SESSION_SECRET) return ''
  let row
  try {
    row = await env.DB.prepare('SELECT access_token_enc, refresh_token_enc, expires_at FROM merchant_mp WHERE merchant_id = ?').bind(merchantId).first()
  } catch { return '' }
  if (!row) return ''
  const access = await decryptText(env, row.access_token_enc)
  const expires = Date.parse(row.expires_at || '')
  if (access && (!Number.isFinite(expires) || expires - Date.now() > 3 * 24 * 3600 * 1000)) return access
  const refresh = await decryptText(env, row.refresh_token_enc)
  if (!refresh || !(env.Client_ID || env.MP_CLIENT_ID) || !(env.Client_Secret || env.MP_CLIENT_SECRET)) return access
  try {
    const response = await fetch(`${MP_API}/oauth/token`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', accept: 'application/json' },
      body: JSON.stringify({ client_id: (env.Client_ID || env.MP_CLIENT_ID), client_secret: (env.Client_Secret || env.MP_CLIENT_SECRET), grant_type: 'refresh_token', refresh_token: refresh }),
    })
    const data = await response.json().catch(() => ({}))
    if (!response.ok || !data.access_token) {
      console.error('Falha ao renovar token do lojista:', merchantId, response.status)
      return access
    }
    await saveMerchantMp(env, merchantId, { ...data, refresh_token: data.refresh_token || refresh })
    return data.access_token
  } catch (err) {
    console.error('Erro ao renovar token do lojista:', err)
    return access
  }
}

async function mpConnectStart(request, env, url) {
  if (!sameOrigin(request)) return error('Origem não autorizada', 403)
  const auth = await requireMerchant(request, env)
  if (auth.response) return auth.response
  if (!(env.Client_ID || env.MP_CLIENT_ID) || !(env.Client_Secret || env.MP_CLIENT_SECRET) || !env.SESSION_SECRET) return error('Pagamento online ainda não está configurado', 503)
  const payload = toBase64Url(new TextEncoder().encode(JSON.stringify({ mid: auth.merchant.id, exp: Math.floor(Date.now() / 1000) + 900 })))
  const signature = toBase64Url(await signSessionPayload(payload, `${env.SESSION_SECRET}:mp-oauth`))
  const query = new URLSearchParams({
    client_id: (env.Client_ID || env.MP_CLIENT_ID), response_type: 'code', platform_id: 'mp',
    state: `${payload}.${signature}`, redirect_uri: mpRedirectUri(url),
  })
  return json({ url: `${MP_AUTH_URL}?${query}` })
}

async function mpOauthCallback(url, env) {
  const back = (result) => new Response(null, { status: 302, headers: { location: `${url.origin}/painel/pagamento.html?mp=${result}`, 'cache-control': 'no-store' } })
  if (url.searchParams.get('error')) return back('negado')
  const code = url.searchParams.get('code') || ''
  const [payload, signature, extra] = (url.searchParams.get('state') || '').split('.')
  if (!code || !payload || !signature || extra || !env.SESSION_SECRET || !(env.Client_ID || env.MP_CLIENT_ID) || !(env.Client_Secret || env.MP_CLIENT_SECRET)) return back('erro')
  let merchantId
  try {
    const expected = await signSessionPayload(payload, `${env.SESSION_SECRET}:mp-oauth`)
    if (!secureEqual(expected, fromBase64Url(signature))) return back('erro')
    const state = JSON.parse(new TextDecoder().decode(fromBase64Url(payload)))
    if (!Number.isInteger(state.mid) || !Number.isInteger(state.exp) || state.exp <= Math.floor(Date.now() / 1000)) return back('erro')
    merchantId = state.mid
  } catch {
    return back('erro')
  }
  try {
    const response = await fetch(`${MP_API}/oauth/token`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', accept: 'application/json' },
      body: JSON.stringify({ client_id: (env.Client_ID || env.MP_CLIENT_ID), client_secret: (env.Client_Secret || env.MP_CLIENT_SECRET), grant_type: 'authorization_code', code, redirect_uri: mpRedirectUri(url) }),
    })
    const data = await response.json().catch(() => ({}))
    if (!response.ok || !data.access_token) {
      console.error('Mercado Pago recusou a conexão do lojista:', response.status, JSON.stringify(data).slice(0, 300))
      return back('erro')
    }
    await saveMerchantMp(env, merchantId, data)
    return back('ok')
  } catch (err) {
    console.error('Falha ao conectar Mercado Pago do lojista:', err)
    return back('erro')
  }
}

async function mpStatus(request, env) {
  const auth = await requireMerchant(request, env)
  if (auth.response) return auth.response
  let row = null
  try { row = await env.DB.prepare('SELECT mp_user_id FROM merchant_mp WHERE merchant_id = ?').bind(auth.merchant.id).first() } catch { /* tabela ainda não criada */ }
  return json({ connected: !!row, mpUserId: row?.mp_user_id || null })
}

async function mpDisconnect(request, env) {
  if (!sameOrigin(request)) return error('Origem não autorizada', 403)
  const auth = await requireMerchant(request, env)
  if (auth.response) return auth.response
  await env.DB.prepare('DELETE FROM merchant_mp WHERE merchant_id = ?').bind(auth.merchant.id).run()
  return json({ ok: true })
}

// Cria o link de pagamento do pedido na conta do lojista (só Pix e cartão).
async function startOrderPayment(env, url, merchant, slug, order, sellerToken) {
  const orderId = order.id
  const fail = async () => {
    try { await env.DB.prepare('DELETE FROM orders WHERE id = ?').bind(orderId).run() } catch { /* best-effort */ }
    return error('Não foi possível abrir o pagamento agora. Envie o pedido pelo WhatsApp da loja', 502)
  }
  try {
    await env.DB.prepare('UPDATE orders SET online_pay = 1, paid = 0 WHERE id = ?').bind(orderId).run()
    const { results: lines } = await env.DB.prepare('SELECT menu_item_id, item_name, unit_price_cents, quantity FROM order_items WHERE order_id = ?').bind(orderId).all()
    if (!lines.length) return await fail()
    const back = `${url.origin}/${slug}?pago=${orderId}`
    const preference = {
      items: lines.map((l) => ({
        id: String(l.menu_item_id), title: String(l.item_name).slice(0, 120), quantity: Number(l.quantity),
        currency_id: 'BRL', unit_price: Number(l.unit_price_cents) / 100,
      })),
      external_reference: String(orderId),
      notification_url: `${url.origin}/api/mp/webhook?o=${orderId}`,
      back_urls: { success: back, pending: back, failure: back },
      auto_return: 'approved',
      statement_descriptor: String(merchant.business_name || '').replace(/[^A-Za-z0-9 ]/g, '').trim().slice(0, 13) || 'PEDIDO',
      payment_methods: { excluded_payment_types: [{ id: 'ticket' }, { id: 'atm' }] },
      expires: true,
      expiration_date_to: new Date(Date.now() + 60 * 60 * 1000).toISOString().replace('Z', '-00:00'),
    }
    const response = await fetch(`${MP_API}/checkout/preferences`, {
      method: 'POST',
      headers: { authorization: `Bearer ${sellerToken}`, 'content-type': 'application/json' },
      body: JSON.stringify(preference),
    })
    const data = await response.json().catch(() => ({}))
    if (!response.ok || !data.init_point) {
      console.error('Mercado Pago recusou o pagamento do pedido:', orderId, response.status, JSON.stringify(data).slice(0, 500))
      return await fail()
    }
    return json({ id: orderId, totalCents: order.totalCents, status: order.status, payUrl: data.init_point }, 201)
  } catch (err) {
    console.error('Falha ao iniciar pagamento do pedido:', orderId, err)
    return await fail()
  }
}

// Confirma o pagamento de um pedido (consulta o pagamento com o token do próprio lojista).
async function mpOrderWebhook(env, orderId, paymentId) {
  const order = await env.DB.prepare('SELECT id, merchant_id, total_cents, paid FROM orders WHERE id = ? AND online_pay = 1').bind(orderId).first()
  if (!order) return json({ ok: true, ignored: 'pedido não encontrado' })
  if (order.paid) return json({ ok: true, duplicate: true })
  const sellerToken = await merchantMpToken(env, order.merchant_id)
  if (!sellerToken) {
    console.error('Pedido pago, mas o lojista não está conectado:', orderId)
    return error('Lojista sem conexão com o Mercado Pago', 502)
  }
  const response = await fetch(`${MP_API}/v1/payments/${paymentId}`, { headers: { authorization: `Bearer ${sellerToken}` } })
  if (!response.ok) {
    console.error('Falha ao consultar pagamento do pedido:', orderId, paymentId, response.status)
    return error('Não foi possível consultar o pagamento', 502)
  }
  const payment = await response.json()
  if (String(payment.external_reference) !== String(orderId)) return json({ ok: true, ignored: 'referência diferente' })
  if (payment.status !== 'approved') return json({ ok: true, status: payment.status })
  if (payment.currency_id !== 'BRL') return json({ ok: true, ignored: 'moeda diferente de BRL' })
  const amountCents = Math.round(Number(payment.transaction_amount) * 100)
  if (!Number.isSafeInteger(amountCents) || amountCents < Number(order.total_cents)) {
    console.error('Valor pago menor que o pedido:', orderId, amountCents, order.total_cents)
    return json({ ok: true, ignored: 'valor menor que o do pedido' })
  }
  const method = payment.payment_method_id === 'pix' || payment.payment_type_id === 'bank_transfer' ? 'pix' : 'cartao'
  await env.DB.prepare('UPDATE orders SET paid = 1, payment_method = ?, mp_payment_id = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ? AND paid = 0')
    .bind(method, String(paymentId), orderId).run()
  return json({ ok: true, orderId, paid: true })
}

// O cliente volta do Mercado Pago e a loja pergunta se o pagamento já foi confirmado.
async function publicOrderStatus(url, env) {
  const id = Number(url.searchParams.get('id'))
  const slug = cleanString(url.searchParams.get('slug'), 80).toLowerCase()
  if (!Number.isInteger(id) || id < 1 || !/^[a-z0-9-]+$/.test(slug)) return error('Pedido não encontrado', 404)
  const row = await env.DB.prepare('SELECT o.paid FROM orders o JOIN merchants m ON m.id = o.merchant_id WHERE o.id = ? AND m.slug = ?').bind(id, slug).first()
  if (!row) return error('Pedido não encontrado', 404)
  return json({ paid: Number(row.paid) === 1 })
}

// ===== Pix direto (chave Pix do próprio lojista) e forma de pagamento escolhida pelo cliente =====
// O dinheiro vai direto para a conta do lojista. O app NÃO consegue saber sozinho que o Pix chegou:
// o pedido fica "aguardando confirmação" e o lojista toca em "Recebi" depois de conferir no banco.
const PAY_CHOICES = ['mp', 'pix', 'entrega_dinheiro', 'entrega_cartao', 'entrega_pix', 'mesa_balcao']
const MAX_TABLES = 60
let pixSchemaReady = false

// Cria no banco, sozinho, só o que falta: merchants.pix_key e orders.pay_choice
async function ensurePixSchema(env) {
  if (pixSchemaReady) return true
  try {
    const m = await env.DB.prepare('PRAGMA table_info(merchants)').all()
    if (!(m.results || []).some((c) => c.name === 'pix_key')) await env.DB.prepare('ALTER TABLE merchants ADD COLUMN pix_key TEXT').run()
    const o = await env.DB.prepare('PRAGMA table_info(orders)').all()
    if (!(o.results || []).some((c) => c.name === 'pay_choice')) await env.DB.prepare('ALTER TABLE orders ADD COLUMN pay_choice TEXT').run()
    // Mesas com QR code: quantidade de mesas da loja e número da mesa em cada pedido
    if (!(m.results || []).some((c) => c.name === 'table_count')) await env.DB.prepare('ALTER TABLE merchants ADD COLUMN table_count INTEGER NOT NULL DEFAULT 0').run()
    if (!(o.results || []).some((c) => c.name === 'table_number')) await env.DB.prepare('ALTER TABLE orders ADD COLUMN table_number INTEGER').run()
    pixSchemaReady = true
    return true
  } catch (err) {
    console.error('Falha ao preparar as colunas do Pix direto:', err)
    return false
  }
}

function normalizePixKey(type, raw) {
  const text = String(raw ?? '').trim()
  if (type === 'cpf_cnpj') {
    const d = text.replace(/\D/g, '')
    if (d.length !== 11 && d.length !== 14) return { error: 'CPF deve ter 11 números e CNPJ deve ter 14' }
    return { key: d }
  }
  if (type === 'celular') {
    let d = text.replace(/\D/g, '')
    if ((d.length === 12 || d.length === 13) && d.startsWith('55')) d = d.slice(2)
    if (d.length !== 10 && d.length !== 11) return { error: 'Celular com DDD, por exemplo (17) 99999-9999' }
    return { key: `+55${d}` }
  }
  if (type === 'email') {
    const e = text.toLowerCase()
    if (e.length > 77 || !/^[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}$/.test(e)) return { error: 'E-mail inválido' }
    return { key: e }
  }
  if (type === 'aleatoria') {
    const k = text.toLowerCase()
    if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(k)) return { error: 'Chave aleatória inválida. Copie do app do banco, é um código com 36 caracteres' }
    return { key: k }
  }
  return { error: 'Escolha o tipo da chave' }
}

function emv(id, value) {
  return id + String(value.length).padStart(2, '0') + value
}

function pixCrc16(text) {
  let crc = 0xffff
  for (let i = 0; i < text.length; i++) {
    crc ^= text.charCodeAt(i) << 8
    for (let j = 0; j < 8; j++) crc = (crc & 0x8000) ? ((crc << 1) ^ 0x1021) & 0xffff : (crc << 1) & 0xffff
  }
  return crc.toString(16).toUpperCase().padStart(4, '0')
}

function pixAscii(text, max) {
  return String(text || '').normalize('NFD').replace(/[\u0300-\u036f]/g, '').replace(/[^A-Za-z0-9 ]/g, '').trim().toUpperCase().slice(0, max)
}

// Pix "copia e cola" (BR Code estático) com o valor do pedido
function buildPixCode(key, name, city, cents) {
  const account = emv('00', 'br.gov.bcb.pix') + emv('01', key)
  const body = emv('00', '01') + emv('01', '11') + emv('26', account) + emv('52', '0000') + emv('53', '986')
    + emv('54', (cents / 100).toFixed(2)) + emv('58', 'BR')
    + emv('59', pixAscii(name, 25) || 'LOJA') + emv('60', pixAscii(city, 15) || 'BRASIL')
    + emv('62', emv('05', '***')) + '6304'
  return body + pixCrc16(body)
}

async function merchantPixGet(request, env) {
  const auth = await requireMerchant(request, env)
  if (auth.response) return auth.response
  await ensurePixSchema(env)
  let row = null
  try { row = await env.DB.prepare('SELECT pix_key FROM merchants WHERE id = ?').bind(auth.merchant.id).first() } catch { /* coluna ainda não criada */ }
  return json({ pixKey: row?.pix_key || '' })
}

async function merchantPixSave(request, env) {
  if (!sameOrigin(request)) return error('Origem não autorizada', 403)
  const auth = await requireMerchant(request, env)
  if (auth.response) return auth.response
  let body
  try { body = await readJson(request, 2_048) } catch { return error('Solicitação inválida') }
  if (!(await ensurePixSchema(env))) return error('Não foi possível preparar o banco agora. Tente de novo em instantes', 500)
  if (body?.remove === true) {
    await env.DB.prepare('UPDATE merchants SET pix_key = NULL WHERE id = ?').bind(auth.merchant.id).run()
    return json({ ok: true, pixKey: '' })
  }
  const parsed = normalizePixKey(cleanString(body?.type, 20), body?.key)
  if (parsed.error) return error(parsed.error, 422)
  await env.DB.prepare('UPDATE merchants SET pix_key = ? WHERE id = ?').bind(parsed.key, auth.merchant.id).run()
  return json({ ok: true, pixKey: parsed.key })
}

// ===== Mesas com QR code =====
async function merchantTablesGet(request, env) {
  const auth = await requireMerchant(request, env)
  if (auth.response) return auth.response
  await ensurePixSchema(env)
  const row = await env.DB.prepare('SELECT slug, business_name, table_count FROM merchants WHERE id = ?').bind(auth.merchant.id).first()
  return json({ tableCount: Number(row?.table_count || 0), slug: row?.slug || '', businessName: row?.business_name || '', max: MAX_TABLES })
}

async function merchantTablesSave(request, env) {
  if (!sameOrigin(request)) return error('Origem não autorizada', 403)
  const auth = await requireMerchant(request, env)
  if (auth.response) return auth.response
  let body
  try { body = await readJson(request, 1_024) } catch { return error('Solicitação inválida') }
  const count = Number(body?.count)
  if (!Number.isInteger(count) || count < 0 || count > MAX_TABLES) return error(`Informe de 0 a ${MAX_TABLES} mesas`, 422)
  await ensurePixSchema(env)
  await env.DB.prepare('UPDATE merchants SET table_count = ? WHERE id = ?').bind(count, auth.merchant.id).run()
  return json({ ok: true, tableCount: count })
}

// "Marcar todos como recebidos": só os pedidos enviados (ids) que ainda estão "a receber"
async function merchantOrdersMarkPaid(request, env) {
  if (!sameOrigin(request)) return error('Origem não autorizada', 403)
  const auth = await requireMerchant(request, env)
  if (auth.response) return auth.response
  let body
  try { body = await readJson(request, 4_096) } catch { return error('Solicitação inválida') }
  const ids = Array.isArray(body?.ids) ? [...new Set(body.ids.map(Number).filter((n) => Number.isInteger(n) && n > 0))].slice(0, 100) : []
  if (!ids.length) return error('Nenhum pedido selecionado', 422)
  await ensurePixSchema(env)
  const res = await env.DB.prepare(`
    UPDATE orders SET paid = 1,
      payment_method = CASE pay_choice WHEN 'pix' THEN 'pix' WHEN 'entrega_pix' THEN 'pix' WHEN 'entrega_cartao' THEN 'cartao' WHEN 'entrega_dinheiro' THEN 'dinheiro' ELSE payment_method END,
      updated_at = CURRENT_TIMESTAMP
    WHERE merchant_id = ? AND paid = 0 AND status != 'cancelled' AND id IN (${ids.map(() => '?').join(', ')})
  `).bind(auth.merchant.id, ...ids).run()
  return json({ ok: true, updated: res.meta?.changes || 0 })
}

// ===== Guardiã do Repositório =====
const GUARDIAN_MAX_CHARS = 12_000

function guardianText(value) {
  return typeof value === 'string' ? value.slice(0, GUARDIAN_MAX_CHARS) : ''
}

async function aiReview(request, env) {
  if (!sameOrigin(request)) return error('Origem não autorizada', 403)

  let body
  try { body = await readJson(request, 65_536) } catch {
    return error('JSON inválido ou muito grande', 413)
  }

  const filePath = cleanString(body?.path, 300)
  const situation = cleanString(body?.situation, 30)
  const newContent = guardianText(body?.newContent)
  const oldContent = guardianText(body?.oldContent)

  if (!filePath) return error('Informe o caminho do arquivo', 422)
  if (!['novo', 'conflito', 'duplicado'].includes(situation)) {
    return error('Situação inválida. Use: novo, conflito ou duplicado', 422)
  }
  if (!newContent) return error('Informe o conteúdo do arquivo novo', 422)

  const lowerPath = filePath.toLowerCase()
  const content = `${lowerPath}\n${newContent.toLowerCase()}\n${oldContent.toLowerCase()}`

  const sensitiveTerms = [
    'api_key', 'apikey', 'secret', 'senha', 'password', 'token',
    'access_token', 'private_key', 'credential', 'credencial',
    'sk-', 'postgres://', 'mysql://', 'mongodb://', 'supabase'
  ]

  const riskyTerms = [
    'drop table', 'delete from', 'truncate table', 'rm -rf',
    'eval(', 'child_process', 'curl | bash', 'http://', 'https://',
    'mercadopago', 'stripe', 'pagamento', 'pix', 'cobrança', 'cobranca'
  ]

  const sensitive = sensitiveTerms.filter((term) => content.includes(term))
  const risky = riskyTerms.filter((term) => content.includes(term))

  let decision = 'entrar'
  let confidence = 'alta'
  let reason = 'Arquivo aparentemente seguro para integração.'
  const risks = []
  const steps = []

  if (sensitive.length > 0) {
    decision = 'acao_manual'
    confidence = 'alta'
    reason = 'O arquivo contém possíveis credenciais, chaves ou configurações sensíveis.'
    risks.push(`Termos sensíveis encontrados: ${sensitive.join(', ')}.`)
    steps.push('Revise o arquivo manualmente antes de integrar.')
    steps.push('Remova chaves, senhas e dados privados antes de enviar.')
  } else if (risky.length > 0) {
    decision = 'acao_manual'
    confidence = 'media'
    reason = 'O arquivo contém termos que exigem revisão manual.'
    risks.push(`Termos que exigem atenção: ${risky.join(', ')}.`)
    steps.push('Confira se os links, comandos e integrações são legítimos.')
  } else if (situation === 'conflito') {
    decision = 'atualizar'
    confidence = 'media'
    reason = 'Há conteúdo anterior e a versão nova pode atualizar o repositório.'
    steps.push('Compare as diferenças antes de confirmar a atualização.')
  } else if (situation === 'duplicado') {
    decision = 'manter_antigo'
    confidence = 'media'
    reason = 'Arquivo duplicado: mantenha a versão já existente, salvo indicação contrária.'
    steps.push('Confirme se a versão nova traz melhoria real.')
  }

  return json({
    ok: true,
    path: filePath,
    situation,
    decision,
    confidence,
    reason,
    risks,
    steps,
  })
}

async function serveAsset(request, env, url, path) {
  if (!env.ASSETS) return new Response('Asset binding ASSETS não configurado', { status: 500 })
  let assetRequest = request
  const isAdminPage = path === '/admin' || path === '/admin.html'
  if (path === '/admin' && request.method === 'GET') {
    assetRequest = new Request(new URL('/admin.html', url), request)
  }
  const response = await env.ASSETS.fetch(assetRequest)
  if (!isAdminPage) return response
  const headers = new Headers(response.headers)
  headers.set('cache-control', 'no-store')
  headers.set('x-frame-options', 'DENY')
  headers.set('referrer-policy', 'same-origin')
  headers.set('content-security-policy', "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'self'; object-src 'none';")
  return new Response(response.body, { status: response.status, statusText: response.statusText, headers })
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url)
    const path = url.pathname.replace(/\/$/, '') || '/'

    try {
      if (path.startsWith('/l/') && request.method === 'GET' && env.ASSETS) return await env.ASSETS.fetch(new Request(new URL('/loja/', url), request))
      if (path === '/api/admin/login' && request.method === 'POST') return await adminLogin(request, env)
      if (path === '/api/admin/logout' && request.method === 'POST') return adminLogout()
      if (path === '/api/admin/session' && request.method === 'GET') {
        return await isAdmin(request, env) ? json({ ok: true }) : error('Não autorizado', 401)
      }
      if (path.startsWith('/api/admin/')) {
        if (!await isAdmin(request, env)) return error('Não autorizado', 401)
        if (path === '/api/admin/summary' && request.method === 'GET') return await adminSummary(env)
        if (path === '/api/admin/merchants' && request.method === 'GET') return await listMerchants(request, env)
        if (path === '/api/admin/orders' && request.method === 'GET') return await adminOrders(url, env)
        const paymentMatch = path.match(/^\/api\/admin\/merchants\/(\d+)\/payments$/)
        if (paymentMatch && request.method === 'POST') return await recordManualPayment(request, env, Number(paymentMatch[1]))
        const orderMatch = path.match(/^\/api\/admin\/orders\/(\d+)$/)
        if (orderMatch && request.method === 'PATCH') return await updateOrder(request, env, Number(orderMatch[1]))
        return error('Rota administrativa não encontrada', 404)
      }
      if (path === '/api/health' && request.method === 'GET') {
        await env.DB.prepare('SELECT 1').first()
        return json({ ok: true })
      }
      if (path === '/api/menu' && request.method === 'GET') return await getMenu(url, env)
      if (path === '/api/merchant/login' && request.method === 'POST') return await merchantLogin(request, env)
      if (path === '/api/merchant/logout' && request.method === 'POST') return merchantLogout()
      if (path === '/api/merchant/session' && request.method === 'GET') return await merchantSession(request, env)
      if (path === '/api/merchant/store' && request.method === 'GET') return await merchantStoreGet(request, env)
      if (path === '/api/merchant/store' && request.method === 'POST') return await merchantStoreSave(request, env)
      if (path === '/api/merchant/menu' && request.method === 'GET') return await merchantMenuList(request, env)
      if (path === '/api/merchant/menu' && request.method === 'POST') return await merchantMenuSave(request, env)
      if (path === '/api/merchant/menu/photo' && request.method === 'POST') return await merchantPhotoSave(request, env, url)
      if (path === '/api/merchant/menu/photo/delete' && request.method === 'POST') return await merchantPhotoDelete(request, env)
      const photoMatch = path.match(/^\/api\/photo\/(\d+)$/)
      if (photoMatch && request.method === 'GET') return await publicPhoto(env, Number(photoMatch[1]))
      if (path === '/api/merchant/menu/toggle' && request.method === 'POST') return await merchantMenuToggle(request, env)
      if (path === '/api/merchant/menu/delete' && request.method === 'POST') return await merchantMenuDelete(request, env)
      if (path === '/api/merchant/sale' && request.method === 'POST') return await merchantSale(request, env)
      if (path === '/api/merchant/orders' && request.method === 'GET') return await merchantOrdersList(request, env, url)
      if (path === '/api/merchant/orders/update' && request.method === 'POST') return await merchantOrderUpdate(request, env)
      if (path === '/api/merchant/tables' && request.method === 'GET') return await merchantTablesGet(request, env)
      if (path === '/api/merchant/tables' && request.method === 'POST') return await merchantTablesSave(request, env)
      if (path === '/api/merchant/pix' && request.method === 'GET') return await merchantPixGet(request, env)
      if (path === '/api/merchant/pix' && request.method === 'POST') return await merchantPixSave(request, env)
      if (path === '/api/merchant/orders/mark-paid' && request.method === 'POST') return await merchantOrdersMarkPaid(request, env)
      if (path === '/api/merchant/summary' && request.method === 'GET') return await merchantSummary(request, env, url)
      if (path === '/api/merchant/mp/connect' && request.method === 'POST') return await mpConnectStart(request, env, url)
      if (path === '/api/merchant/mp/status' && request.method === 'GET') return await mpStatus(request, env)
      if (path === '/api/merchant/mp/disconnect' && request.method === 'POST') return await mpDisconnect(request, env)
      if (path === '/api/mp/oauth/callback' && request.method === 'GET') return await mpOauthCallback(url, env)
      if (path === '/api/public/order/status' && request.method === 'GET') return await publicOrderStatus(url, env)
      if (path === '/api/public/store' && request.method === 'GET') return await publicStore(url, env)
      if (path === '/api/public/order' && request.method === 'POST') return await publicOrder(request, env)
      if (path === '/api/merchants' && request.method === 'POST') return await createMerchant(request, env)
      if (path === '/api/merchants' && request.method === 'GET') return await listMerchants(request, env)
      if (path === '/api/orders' && request.method === 'POST') return await createOrder(request, env)
      if (path === '/api/checkout' && request.method === 'POST') return await createCheckout(request, env, url)
      if (path === '/api/mp/webhook' && request.method === 'POST') return await mpWebhook(request, env, url)
      if (path === '/api/orders' && request.method === 'GET') return await listOrders(request, env)
      if (path === '/api/ai/review' && request.method === 'POST') return await aiReview(request, env)
      if (path.startsWith('/api/')) return error('Rota não encontrada', 404)
      if (request.method === 'GET' && env.ASSETS && /^\/[a-z0-9-]+$/.test(path) && !slugProblem(path.slice(1))) {
        const store = await env.DB.prepare('SELECT 1 AS ok FROM merchants WHERE slug = ?').bind(path.slice(1)).first()
        if (store) return await env.ASSETS.fetch(new Request(new URL('/loja/', url), request))
      }
      return await serveAsset(request, env, url, path)
    } catch (err) {
      console.error('Erro não tratado no Worker:', err)
      return error('Erro interno do servidor', 500)
    }
  },
}
