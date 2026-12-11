require('dotenv').config();

const express = require('express');
const Joi = require('joi');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const crypto = require('crypto');
const { PrismaClient } = require('@prisma/client');
const swagger = require('swagger-ui-express');


const db = new PrismaClient();
const app = express();
const secret = process.env.JWT_SECRET;
const refreshSecret = process.env.REFRESH_SECRET;


if (!secret || !refreshSecret || secret.length < 32 || refreshSecret.length < 32 || secret === refreshSecret) {
  throw Error('Configure distinct JWT secrets (32+ characters)');
}

app.use(express.json());

// Вспомогательные функции
const fail = (status, message) => Object.assign(new Error(message), { status });
const wrap = (fn) => (req, res, next) => Promise.resolve().then(() => fn(req, res, next)).catch(next);

const validate = (schema) => (req, res, next) => {
  const { error, value } = schema.validate(req.body, { abortEarly: false });
  if (error) return next(fail(400, error.message));
  req.body = value;
  next();
};

const id = (v) => {
  const n = Number(v);
  if (!Number.isSafeInteger(n) || n < 1 || n > 2147483647) throw fail(400, 'Invalid id');
  return n;
};

const hash = (v) => crypto.createHash('sha256').update(v).digest('hex');
const publicUser = ({ id, email, name, role }) => ({ id, email, name, role });

// Middleware авторизации
const auth = wrap(async (req, res, next) => {
  let payload;
  try {
    payload = jwt.verify((req.headers.authorization || '').replace(/^Bearer /, ''), secret, { algorithms: ['HS256'] });
    if (payload.type !== 'access') throw Error();
  } catch {
    throw fail(401, 'Invalid access token');
  }
  req.user = await db.user.findUnique({ where: { id: payload.sub } });
  if (!req.user) throw fail(401, 'Unknown user');
  next();
});

const admin = (req, res, next) => req.user.role === 'ADMIN' ? next() : next(fail(403, 'Admin only'));
const roles = (...allowed) => (req, res, next) => allowed.includes(req.user.role) ? next() : next(fail(403, 'Forbidden'));

// Генерация токенов
async function tokens(user, client = db) {
  const accessToken = jwt.sign({ sub: user.id, type: 'access' }, secret, { expiresIn: '15m' });
  const refreshToken = jwt.sign({ sub: user.id, type: 'refresh', jti: crypto.randomUUID() }, refreshSecret, { expiresIn: '7d' });
  await client.refreshToken.create({
    data: {
      hash: hash(refreshToken),
      userId: user.id,
      expiresAt: new Date(Date.now() + 604800000),
    },
  });
  return { accessToken, refreshToken, user: publicUser(user) };
}

// Пагинация
function pagination(q) {
  const page = id(q.page ?? 1);
  const limit = id(q.limit ?? 10);
  if (limit > 100 || (page - 1) * limit > 2147483647) throw fail(400, 'Invalid pagination');
  return { page, limit };
}

async function list(model, where, q, include) {
  const { page, limit } = pagination(q);
  const [data, total] = await db.$transaction([
    model.findMany({ where, include, skip: (page - 1) * limit, take: limit, orderBy: { id: 'desc' } }),
    model.count({ where }),
  ]);
  return { data, meta: { total, page, limit, pages: Math.ceil(total / limit) } };
}

// Поиск
const search = (q) => q.search ? { name: { contains: String(q.search), mode: 'insensitive' } } : {};

// Схемы валидации
const credentials = {
  email: Joi.string().email({ tlds: { allow: false } }).lowercase().required(),
  password: Joi.string().min(8).max(72).required(),
};

const subjectFields = { name: Joi.string().trim().min(1).max(200) };
const slotFields = {
  subjectId: Joi.number().integer().positive(),
  startsAt: Joi.date().iso().greater('now'),
  price: Joi.number().integer().min(1).max(2147483647),
};
const refreshSchema = Joi.object({ refreshToken: Joi.string().required() });

// --- Авторизация ---
app.post('/api/auth/register', validate(Joi.object({
  ...credentials,
  name: Joi.string().trim().min(1).required(),
  role: Joi.string().valid('STUDENT', 'TUTOR').default('STUDENT'),
})), wrap(async (req, res) => {
  const { password, ...data } = req.body;
  const user = await db.user.create({ data: { ...data, password: await bcrypt.hash(password, 12) } });
  res.status(201).json(await tokens(user));
}));

app.post('/api/auth/login', validate(Joi.object(credentials)), wrap(async (req, res) => {
  const user = await db.user.findUnique({ where: { email: req.body.email } });
  if (!user || !await bcrypt.compare(req.body.password, user.password)) throw fail(401, 'Invalid credentials');
  res.json(await tokens(user));
}));

app.post('/api/auth/refresh', validate(refreshSchema), wrap(async (req, res) => {
  const token = req.body.refreshToken;
  let p;
  try {
    p = jwt.verify(token, refreshSecret, { algorithms: ['HS256'] });
    if (p.type !== 'refresh') throw Error();
  } catch {
    throw fail(401, 'Invalid refresh token');
  }
  const result = await db.$transaction(async (tx) => {
    const deleted = await tx.refreshToken.deleteMany({
      where: { hash: hash(token), userId: p.sub, expiresAt: { gt: new Date() } },
    });
    if (!deleted.count) throw fail(401, 'Revoked token');
    const user = await tx.user.findUnique({ where: { id: p.sub } });
    return tokens(user, tx);
  });
  res.json(result);
}));

app.post('/api/auth/logout', validate(refreshSchema), wrap(async (req, res) => {
  await db.refreshToken.deleteMany({ where: { hash: hash(req.body.refreshToken) } });
  res.status(204).end();
}));

// --- Предметы (Subjects) ---
app.get('/api/subjects', wrap(async (req, res) => res.json(await list(db.subject, search(req.query), req.query))));

app.get('/api/subjects/:id', wrap(async (req, res) => {
  const s = await db.subject.findUnique({ where: { id: id(req.params.id) } });
  if (!s) throw fail(404, 'Not found');
  res.json(s);
}));

app.post('/api/subjects', auth, admin, validate(Joi.object({ name: subjectFields.name.required() })), wrap(async (req, res) => {
  res.status(201).json(await db.subject.create({ data: req.body }));
}));

app.patch('/api/subjects/:id', auth, admin, validate(Joi.object(subjectFields).min(1)), wrap(async (req, res) => {
  res.json(await db.subject.update({ where: { id: id(req.params.id) }, data: req.body }));
}));

app.delete('/api/subjects/:id', auth, admin, wrap(async (req, res) => {
  await db.subject.delete({ where: { id: id(req.params.id) } });
  res.status(204).end();
}));

// --- Репетиторы (Tutors) ---
app.get('/api/tutors', wrap(async (req, res) => {
  const { page, limit } = pagination(req.query);
  const where = { role: 'TUTOR', ...search(req.query) };
  const [data, total] = await db.$transaction([
    db.user.findMany({ where, select: { id: true, name: true, role: true }, skip: (page - 1) * limit, take: limit, orderBy: { id: 'desc' } }),
    db.user.count({ where }),
  ]);
  res.json({ data, meta: { total, page, limit, pages: Math.ceil(total / limit) } });
}));

// --- Слоты (Slots) ---
const slotInclude = { subject: true, tutor: { select: { id: true, name: true } }, booking: { select: { status: true } } };

app.get('/api/slots', wrap(async (req, res) => {
  const w = {};
  for (const k of ['subjectId', 'tutorId']) if (req.query[k] !== undefined) w[k] = id(req.query[k]);
  if (req.query.available !== undefined) {
    if (!['true', 'false'].includes(req.query.available)) throw fail(400, 'Invalid available');
    w.booking = req.query.available === 'true' ? { is: null } : { isNot: null };
  }
  if (req.query.search) w.subject = { name: { contains: String(req.query.search), mode: 'insensitive' } };
  res.json(await list(db.slot, w, req.query, slotInclude));
}));

async function slot(req, client = db) {
  const s = await client.slot.findUnique({ where: { id: id(req.params.id) }, include: slotInclude });
  if (!s) throw fail(404, 'Slot not found');
  return s;
}

app.get('/api/slots/:id', wrap(async (req, res) => res.json(await slot(req))));

app.post('/api/slots', auth, roles('TUTOR'), validate(Joi.object(Object.fromEntries(Object.entries(slotFields).map(([k, v]) => [k, v.required()])))), wrap(async (req, res) => {
  res.status(201).json(await db.slot.create({ data: { ...req.body, tutorId: req.user.id }, include: slotInclude }));
}));

async function editSlot(req, remove) {
  return db.$transaction(async (tx) => {
    const s = await slot(req, tx);
    if (req.user.role !== 'ADMIN' && s.tutorId !== req.user.id) throw fail(403, 'Not your slot');
    if (s.booking) throw fail(409, 'Slot has booking');
    return remove ? tx.slot.delete({ where: { id: s.id } }) : tx.slot.update({ where: { id: s.id }, data: req.body, include: slotInclude });
  }, { isolationLevel: 'Serializable' });
}

app.patch('/api/slots/:id', auth, roles('TUTOR', 'ADMIN'), validate(Joi.object(slotFields).min(1)), wrap(async (req, res) => {
  res.json(await editSlot(req, false));
}));

app.delete('/api/slots/:id', auth, roles('TUTOR', 'ADMIN'), wrap(async (req, res) => {
  await editSlot(req, true);
  res.status(204).end();
}));

// --- Бронирования (Bookings) ---
const bookingInclude = { slot: { include: { subject: true, tutor: { select: { id: true, name: true } } } } };

async function owned(req, client = db) {
  const b = await client.booking.findUnique({ where: { id: id(req.params.id) }, include: bookingInclude });
  if (!b) throw fail(404, 'Booking not found');
  if (req.user.role !== 'ADMIN' && b.studentId !== req.user.id && b.slot.tutorId !== req.user.id) throw fail(403, 'Not your booking');
  return b;
}

app.get('/api/bookings', auth, wrap(async (req, res) => {
  const w = req.user.role === 'ADMIN' ? {} : req.user.role === 'TUTOR' ? { slot: { tutorId: req.user.id } } : { studentId: req.user.id };
  if (req.query.status) {
    if (!['PENDING', 'CONFIRMED', 'CANCELLED'].includes(req.query.status)) throw fail(400, 'Invalid status');
    w.status = req.query.status;
  }
  res.json(await list(db.booking, w, req.query, bookingInclude));
}));

app.get('/api/bookings/:id', auth, wrap(async (req, res) => res.json(await owned(req))));

app.post('/api/bookings', auth, roles('STUDENT'), validate(Joi.object({ slotId: Joi.number().integer().positive().required() })), wrap(async (req, res) => {
  const b = await db.$transaction(async (tx) => {
    const s = await tx.slot.findUnique({ where: { id: req.body.slotId } });
    if (!s) throw fail(404, 'Slot not found');
    if (s.startsAt <= new Date()) throw fail(409, 'Slot in past');
    return tx.booking.create({ data: { slotId: s.id, studentId: req.user.id }, include: bookingInclude });
  }, { isolationLevel: 'Serializable' });
  res.status(201).json(b);
}));

app.patch('/api/bookings/:id', auth, validate(Joi.object({ status: Joi.string().valid('CONFIRMED', 'CANCELLED').required() })), wrap(async (req, res) => {
  const b = await owned(req);
  if (req.body.status === 'CONFIRMED' && req.user.role === 'STUDENT') throw fail(403, 'Tutor or admin only');
  const changed = await db.booking.updateMany({ where: { id: b.id, status: 'PENDING' }, data: { status: req.body.status } });
  if (!changed.count) throw fail(409, 'Booking is not pending');
  res.json(await db.booking.findUnique({ where: { id: b.id }, include: bookingInclude }));
}));

app.delete('/api/bookings/:id', auth, wrap(async (req, res) => {
  const b = await owned(req);
  if (req.user.role === 'TUTOR') throw fail(403, 'Forbidden');
  const r = await db.booking.deleteMany({ where: { id: b.id, status: 'CANCELLED' } });
  if (!r.count) throw fail(409, 'Cancel booking first');
  res.status(204).end();
}));

// --- Корневые маршруты и Swagger ---
app.get('/', (req, res) => res.json({ message: 'Tutor API' }));
app.use('/api/docs', swagger.serve, swagger.setup(require('./swagger.json')));

// Обработка 404
app.use((req, res, next) => next(fail(404, 'Route not found')));

// Глобальный обработчик ошибок
app.use((err, req, res, next) => {
  const status = err.status || ({ P2034: 409, P2002: 409, P2003: 409, P2025: 404 }[err.code]) || (err.name === 'PrismaClientValidationError' ? 400 : 500);
  if (status === 500) console.error(err);
  res.status(status).json({ error: status === 500 ? 'Internal server error' : err.message });
});

module.exports = app;
module.exports.db = db;