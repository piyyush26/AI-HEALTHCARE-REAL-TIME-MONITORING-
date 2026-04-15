'use strict';

require('dotenv').config();

const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const bcrypt = require('bcryptjs');
const { connectDB } = require('./db');
const { Patient, Admin, Bed, Vital, Alert, Message, Staff, MLModel } = require('./models');
const seedData = require('./backend/data/seedData');
const bedsController = require('./backend/controllers/beds.controller');
const patientsController = require('./backend/controllers/patients.controller');
const { handleBedsRoute } = require('./backend/routes/beds');
const authController = require('./controllers/auth.controller');
const { authMiddleware } = require('./middleware/auth.middleware');
const { roleMiddleware } = require('./middleware/role.middleware');

const PUBLIC = path.join(__dirname, 'public');
const PORT = 3000;
const DEFAULT_PATIENT_PASSWORD = '123456';
const DEFAULT_ADMIN = {
  email: 'admin@mediai.com',
  password: 'admin123',
  name: 'Hospital Admin',
};
const LOGIN_WINDOW_MS = 15 * 60 * 1000;
const MAX_LOGIN_ATTEMPTS = 5;
const DEV_INSECURE_JWT_SECRET = 'dev-only-insecure-secret-change-me';
const loginAttempts = new Map();
const AUTH_COOKIE_NAME = 'auth_token';

// ── Security: CORS allowed origin ──────────────────────────────────────
const ALLOWED_ORIGIN = process.env.ALLOWED_ORIGIN || 'http://localhost:3000';

// ── Security: Global API rate limiter (120 req / 60 s per IP) ──────────
const API_RATE_LIMIT = 120;
const API_RATE_WINDOW_MS = 60 * 1000;
const apiRateMap = new Map();

function isApiRateLimited(req) {
  const now = Date.now();
  const ip = getClientIp(req);
  const entry = apiRateMap.get(ip);
  if (!entry || now - entry.windowStart >= API_RATE_WINDOW_MS) {
    apiRateMap.set(ip, { windowStart: now, count: 1 });
    return false;
  }
  entry.count += 1;
  return entry.count > API_RATE_LIMIT;
}

// Clean up stale API rate-limit entries every 5 minutes
setInterval(() => {
  const now = Date.now();
  for (const [ip, entry] of apiRateMap.entries()) {
    if (now - entry.windowStart >= API_RATE_WINDOW_MS) apiRateMap.delete(ip);
  }
}, 5 * 60 * 1000);

const diagnoses = [
  { condition: 'Hypertension Stage II', confidence: 94, icd: 'I10', evidence: 'BP >140/90 on 3 readings, family history positive' },
  { condition: 'Type 2 Diabetes', confidence: 87, icd: 'E11', evidence: 'HbA1c 8.2%, fasting glucose 156 mg/dL' },
  { condition: 'Coronary Artery Disease', confidence: 76, icd: 'I25.1', evidence: 'ST changes, troponin elevation 0.8 ng/mL' },
];

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css',
  '.js': 'application/javascript',
  '.json': 'application/json',
  '.png': 'image/png',
  '.svg': 'image/svg+xml',
  '.ico': 'image/x-icon',
};

const requireAdminRole = roleMiddleware('admin');
const requirePatientRole = roleMiddleware('patient');

function ensureAuthenticated(req, res) {
  return authMiddleware(req, res, sendJSON);
}

function ensureAdmin(req, res) {
  return requireAdminRole(req, res, sendJSON);
}

function ensurePatient(req, res) {
  return requirePatientRole(req, res, sendJSON);
}

function buildAuthCookie(token, maxAgeSeconds = 3600) {
  const parts = [
    AUTH_COOKIE_NAME + '=' + encodeURIComponent(token),
    'Path=/',
    'HttpOnly',
    'SameSite=Lax',
    'Max-Age=' + maxAgeSeconds,
  ];

  if (process.env.NODE_ENV === 'production') {
    parts.push('Secure');
  }

  return parts.join('; ');
}

function buildExpiredAuthCookie() {
  const parts = [
    AUTH_COOKIE_NAME + '=',
    'Path=/',
    'HttpOnly',
    'SameSite=Lax',
    'Max-Age=0',
  ];

  if (process.env.NODE_ENV === 'production') {
    parts.push('Secure');
  }

  return parts.join('; ');
}

function setAuthCookie(res, token) {
  res.setHeader('Set-Cookie', buildAuthCookie(token));
}

function clearAuthCookie(res) {
  res.setHeader('Set-Cookie', buildExpiredAuthCookie());
}

function getClientIp(req) {
  const forwarded = req.headers['x-forwarded-for'];
  if (typeof forwarded === 'string' && forwarded.trim()) {
    return forwarded.split(',')[0].trim();
  }
  return req.socket?.remoteAddress || 'unknown';
}

function buildRateLimitKey(req, scope) {
  return `${scope}:${getClientIp(req)}`;
}

function cleanupLoginAttempts(now = Date.now()) {
  for (const [key, entry] of loginAttempts.entries()) {
    if (now - entry.firstAttemptAt >= LOGIN_WINDOW_MS) {
      loginAttempts.delete(key);
    }
  }
}

function isRateLimited(req, scope) {
  const now = Date.now();
  cleanupLoginAttempts(now);
  const key = buildRateLimitKey(req, scope);
  const entry = loginAttempts.get(key);
  if (!entry) return false;
  if (now - entry.firstAttemptAt >= LOGIN_WINDOW_MS) {
    loginAttempts.delete(key);
    return false;
  }
  return entry.count >= MAX_LOGIN_ATTEMPTS;
}

function recordFailedLogin(req, scope) {
  const now = Date.now();
  const key = buildRateLimitKey(req, scope);
  const current = loginAttempts.get(key);
  if (!current || now - current.firstAttemptAt >= LOGIN_WINDOW_MS) {
    loginAttempts.set(key, { count: 1, firstAttemptAt: now });
    return;
  }
  current.count += 1;
}

function clearFailedLogins(req, scope) {
  loginAttempts.delete(buildRateLimitKey(req, scope));
}

async function handleRateLimitedLogin(req, res, scope, handler) {
  if (isRateLimited(req, scope)) {
    return sendJSON(res, { success: false, error: 'Too many login attempts. Please try again in 15 minutes.' }, 429);
  }

  const originalSendJSON = sendJSON;
  let outcomeStatus = 200;
  function trackedSendJSON(targetRes, data, status = 200) {
    outcomeStatus = status;
    return originalSendJSON(targetRes, data, status);
  }

  await handler(trackedSendJSON);

  if (outcomeStatus >= 200 && outcomeStatus < 300) {
    clearFailedLogins(req, scope);
  } else if (outcomeStatus === 401 || outcomeStatus === 400) {
    recordFailedLogin(req, scope);
  }
}

function addSecurityHeaders(headers, origin) {
  headers['X-Content-Type-Options'] = 'nosniff';
  headers['X-Frame-Options'] = 'DENY';
  headers['Referrer-Policy'] = 'no-referrer';
  headers['Access-Control-Allow-Origin'] = origin || ALLOWED_ORIGIN;
  return headers;
}

function sendJSON(res, data, status = 200, origin) {
  const body = JSON.stringify(data);
  res.writeHead(status, addSecurityHeaders({
    'Content-Type': 'application/json',
    'Content-Length': Buffer.byteLength(body),
  }, origin));
  res.end(body);
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let body = '';

    req.on('data', chunk => {
      body += chunk;
      if (body.length > 1e6) {
        reject(new Error('Request body too large'));
        req.destroy();
      }
    });

    req.on('end', () => {
      if (!body) return resolve({});
      try {
        return resolve(JSON.parse(body));
      } catch {
        return reject(new Error('Invalid JSON body'));
      }
    });

    req.on('error', reject);
  });
}

function isValidObjectId(value) {
  return /^[a-fA-F0-9]{24}$/.test(String(value || ''));
}

function formatPatient(doc) {
  if (!doc) return null;

  const patient = doc.toObject ? doc.toObject() : doc;
  const bed = patient.bedId && typeof patient.bedId === 'object' && patient.bedId.bedNumber ? patient.bedId : null;
  const dischargeHistory = Array.isArray(patient.dischargeHistory) ? patient.dischargeHistory : [];
  const lastDischarge = dischargeHistory.length ? dischargeHistory[dischargeHistory.length - 1] : null;
  const bedId = bed
    ? String(bed._id || '')
    : (patient.bedId ? String(patient.bedId) : (lastDischarge && lastDischarge.bedId ? String(lastDischarge.bedId) : null));
  const bedNumber = (bed && bed.bedNumber) || (lastDischarge && lastDischarge.bedNumber) || null;

  return {
    _id: String(patient._id),
    id: patient.patientId || patient.patientCode || String(patient._id),
    patientId: patient.patientId || patient.patientCode || String(patient._id),
    patientCode: patient.patientCode || patient.patientId || String(patient._id),
    name: patient.name,
    age: patient.age,
    gender: patient.gender,
    diagnosis: patient.diagnosis,
    ward: patient.ward,
    bedId,
    bedNumber,
    risk: patient.risk,
    admissionStatus: patient.admissionStatus || 'admitted',
    admittedDate: patient.admittedDate,
    dischargeDate: patient.dischargeDate || null,
    dischargeSummary: patient.dischargeSummary || { diagnosis: '', treatment: '', doctorNotes: '' },
    dischargeHistory: Array.isArray(patient.dischargeHistory) ? patient.dischargeHistory : [],
    admitted: new Date(patient.admittedDate).toISOString().split('T')[0],
    createdAt: patient.createdAt,
    updatedAt: patient.updatedAt,
    doctor: `${patient.ward} Care Team`,
    room: bedNumber || 'Unassigned',
  };
}

function formatAlert(doc, patientCodeOverride) {
  if (!doc) return null;

  const alert = doc.toObject ? doc.toObject() : doc;
  const patientRef = alert.patientId;
  const patientObject = patientRef && typeof patientRef === 'object' && patientRef._id ? patientRef : null;
  const patientMongoId = patientObject ? String(patientObject._id) : (patientRef ? String(patientRef) : null);
  const patientCode = patientCodeOverride || (patientObject ? patientObject.patientCode : null) || patientMongoId;

  return {
    _id: String(alert._id),
    id: String(alert._id),
    patientId: patientMongoId,
    patientCode,
    type: alert.type,
    message: alert.message,
    msg: alert.message,
    acknowledged: alert.acknowledged,
    createdAt: alert.createdAt,
    time: new Date(alert.createdAt).getTime(),
  };
}

function formatMessage(doc) {
  if (!doc) return null;

  const message = doc.toObject ? doc.toObject() : doc;
  return {
    _id: String(message._id),
    id: String(message._id),
    sender: message.sender,
    receiver: message.receiver,
    message: message.message,
    read: message.read,
    timestamp: message.timestamp,
    from: message.sender,
    to: message.receiver,
    text: message.message,
    time: new Date(message.timestamp).getTime(),
  };
}

function formatBed(doc) {
  if (!doc) return null;

  const bed = doc.toObject ? doc.toObject() : doc;
  const pct = bed.totalBeds > 0 ? Math.round((bed.occupiedBeds / bed.totalBeds) * 100) : 0;
  return {
    _id: String(bed._id),
    ward: bed.ward,
    totalBeds: bed.totalBeds,
    occupiedBeds: bed.occupiedBeds,
    availableBeds: bed.availableBeds,
    lastUpdated: bed.lastUpdated,
    total: bed.totalBeds,
    occupied: bed.occupiedBeds,
    available: bed.availableBeds,
    pct,
  };
}

function formatVital(doc) {
  if (!doc) return null;

  const vital = doc.toObject ? doc.toObject() : doc;
  return {
    _id: String(vital._id),
    id: String(vital._id),
    patientId: String(vital.patientId),
    heartRate: vital.heartRate,
    bloodPressure: vital.bloodPressure,
    oxygenLevel: vital.oxygenLevel,
    temperature: vital.temperature,
    timestamp: vital.timestamp,
    bp: vital.bloodPressure,
    spo2: vital.oxygenLevel,
    temp: Number(vital.temperature).toFixed(1),
    respRate: vital.respRate || null,
    glucose: vital.glucose || null,
  };
}

function mapStaffLabel(role) {
  if (role === 'doctor') return 'Doctors';
  if (role === 'nurse') return 'Nurses';
  return 'Administrators';
}

function formatPatientCode(sequence) {
  return 'P' + String(sequence).padStart(3, '0');
}

async function generatePatientCode() {
  const count = await Patient.countDocuments();
  return formatPatientCode(count + 1);
}

async function ensurePatientCodes() {
  const patients = await Patient.find().sort({ createdAt: 1, _id: 1 }).select('+password');
  for (let index = 0; index < patients.length; index += 1) {
    const patient = patients[index];
    const expectedCode = formatPatientCode(index + 1);
    let changed = false;

    if (patient.patientCode !== expectedCode) {
      patient.patientCode = expectedCode;
      changed = true;
    }

    if (patient.patientId !== expectedCode) {
      patient.patientId = expectedCode;
      changed = true;
    }

    if (patient.role !== 'patient') {
      patient.role = 'patient';
      changed = true;
    }

    if (!patient.password) {
      patient.password = DEFAULT_PATIENT_PASSWORD;
      changed = true;
    }

    if (changed) {
      await patient.save();
    }
  }
}

function normalizeRisk(risk) {
  if (['low', 'medium', 'high', 'critical'].includes(risk)) return risk;
  return 'low';
}

function buildVitalsPayload(patientId, risk) {
  const normalizedRisk = normalizeRisk(risk);
  const isHighRisk = normalizedRisk === 'high' || normalizedRisk === 'critical';
  return {
    patientId,
    heartRate: isHighRisk ? 110 + Math.floor(Math.random() * 20) : 68 + Math.floor(Math.random() * 18),
    bloodPressure: isHighRisk
      ? `${145 + Math.floor(Math.random() * 20)}/${90 + Math.floor(Math.random() * 12)}`
      : `${112 + Math.floor(Math.random() * 18)}/${72 + Math.floor(Math.random() * 10)}`,
    oxygenLevel: isHighRisk ? 89 + Math.floor(Math.random() * 5) : 95 + Math.floor(Math.random() * 4),
    temperature: Number((36.2 + Math.random() * 1.6).toFixed(1)),
    respRate: isHighRisk ? 21 + Math.floor(Math.random() * 6) : 14 + Math.floor(Math.random() * 5),
    glucose: 85 + Math.floor(Math.random() * 70),
    timestamp: new Date(),
  };
}

function buildDerivedVitals(risk) {
  const normalizedRisk = normalizeRisk(risk);
  const isHighRisk = normalizedRisk === 'high' || normalizedRisk === 'critical';
  return {
    respRate: isHighRisk ? 21 + Math.floor(Math.random() * 6) : 14 + Math.floor(Math.random() * 5),
    glucose: 85 + Math.floor(Math.random() * 70),
  };
}

function formatModel(doc, index) {
  const model = doc.toObject ? doc.toObject() : doc;
  return {
    _id: String(model._id),
    modelName: model.modelName,
    version: model.version,
    accuracy: model.accuracy,
    createdAt: model.createdAt,
    name: model.modelName,
    type: `Version ${model.version}`,
    auc: Number(Math.min(0.99, Math.max(0.8, (model.accuracy / 100) + 0.03)).toFixed(2)),
    precision: Math.max(75, Math.round(model.accuracy - 3)),
    recall: Math.max(78, Math.round(model.accuracy + 1)),
    status: 'active',
    predictions: 8000 + (index * 2750),
  };
}

async function seedDatabase() {
  const patientCount = await Patient.countDocuments();
  if (patientCount > 0) return;

  const insertedPatients = await Patient.insertMany(
    await Promise.all(seedData.patients.map(async (patient, index) => ({
      ...patient,
      patientId: formatPatientCode(index + 1),
      patientCode: formatPatientCode(index + 1),
      password: await bcrypt.hash(DEFAULT_PATIENT_PASSWORD, 12),
      role: 'patient',
      bedId: null,
      admissionStatus: 'admitted',
    })))
  );

  const patientMap = new Map(insertedPatients.map(patient => [patient.name, patient]));

  await bedsController.ensureBedInventory(seedData.beds);

  await Promise.all(
    insertedPatients.map(patient =>
      Vital.create(buildVitalsPayload(patient._id, patient.risk))
    )
  );

  await Alert.insertMany(
    seedData.alerts.map(alert => ({
      patientId: patientMap.get(alert.patientName)._id,
      type: alert.type,
      message: alert.message,
      acknowledged: alert.acknowledged,
      createdAt: alert.createdAt,
    }))
  );

  await Message.insertMany(seedData.messages);
  await Staff.insertMany(seedData.staff);
  await MLModel.insertMany(seedData.mlModels);
}

async function ensureAdminAccount() {
  const existingAdmin = await Admin.findOne({ email: DEFAULT_ADMIN.email.toLowerCase() }).select('+password');

  if (!existingAdmin) {
    await Admin.create({
      email: DEFAULT_ADMIN.email,
      password: DEFAULT_ADMIN.password,
      role: 'admin',
      name: DEFAULT_ADMIN.name,
    });
    return;
  }

  let changed = false;
  if (existingAdmin.role !== 'admin') {
    existingAdmin.role = 'admin';
    changed = true;
  }
  if (!existingAdmin.password) {
    existingAdmin.password = DEFAULT_ADMIN.password;
    changed = true;
  }
  if (!existingAdmin.name) {
    existingAdmin.name = DEFAULT_ADMIN.name;
    changed = true;
  }

  if (changed) {
    await existingAdmin.save();
  }
}

async function getStats() {
  const [patientCount, criticalAlerts, bedStats, staffSummary, mlModelCount] = await Promise.all([
    Patient.countDocuments({ admissionStatus: 'admitted' }),
    Alert.countDocuments({ type: 'critical', acknowledged: false }),
    bedsController.getBedOccupancyStats(),
    Staff.aggregate([
      {
        $group: {
          _id: '$role',
          total: { $sum: 1 },
          onDuty: {
            $sum: { $cond: ['$availability', 1, 0] },
          },
        },
      },
      { $sort: { _id: 1 } },
    ]),
    MLModel.countDocuments(),
  ]);

  const beds = bedStats.wardStats.map(stat => ({
    ward: stat.ward,
    totalBeds: stat.totalBeds,
    occupiedBeds: stat.occupiedBeds,
    availableBeds: stat.availableBeds,
    total: stat.totalBeds,
    occupied: stat.occupiedBeds,
    available: stat.availableBeds,
    pct: stat.occupancyRate,
  }));

  return {
    activePatients: patientCount,
    criticalAlerts,
    bedOccupancy: bedStats.totalBeds ? Math.round((bedStats.occupiedBeds / bedStats.totalBeds) * 100) : 0,
    mlPredictions: mlModelCount * 12000,
    avgWaitMin: 14,
    surgeriesToday: 23,
    discharges: 31,
    pendingLabs: 47,
    beds,
    staff: staffSummary.map(item => ({
      role: mapStaffLabel(item._id),
      total: item.total,
      onDuty: item.onDuty,
    })),
  };
}

async function getLatestVitalsForPatients(patientIds) {
  if (!patientIds.length) return [];

  const latestVitals = await Vital.aggregate([
    { $match: { patientId: { $in: patientIds } } },
    { $sort: { timestamp: -1 } },
    {
      $group: {
        _id: '$patientId',
        doc: { $first: '$$ROOT' },
      },
    },
  ]);

  return latestVitals.map(item => formatVital(item.doc));
}

async function handleAPI(method, seg, rest, query, req, res) {
  if (seg === 'beds') {
    return handleBedsRoute({ method, rest, query, req, res, readBody, sendJSON });
  }

  if (seg === 'stats') {
    if (method !== 'GET') return sendJSON(res, { success: false, error: 'Method not allowed' }, 405);
    return sendJSON(res, { success: true, data: await getStats() });
  }

  if (seg === 'vitals') {
    if (method === 'GET') {
      const patients = await Patient.find({}, '_id').limit(50).lean();
      const data = await getLatestVitalsForPatients(patients.map(patient => patient._id));
      return sendJSON(res, { success: true, data });
    }

    if (method === 'POST') {
      const body = await readBody(req);
      if (!isValidObjectId(body.patientId)) {
        return sendJSON(res, { success: false, error: 'Valid patientId is required' }, 400);
      }

      const patient = await Patient.findById(body.patientId);
      if (!patient) return sendJSON(res, { success: false, error: 'Patient not found' }, 404);

      const vital = await Vital.create({
        patientId: patient._id,
        heartRate: Number(body.heartRate),
        bloodPressure: body.bloodPressure,
        oxygenLevel: Number(body.oxygenLevel),
        temperature: Number(body.temperature),
        timestamp: body.timestamp ? new Date(body.timestamp) : new Date(),
      });

      const derived = buildDerivedVitals(patient.risk);
      const payload = {
        ...formatVital(vital),
        respRate: body.respRate ?? derived.respRate,
        glucose: body.glucose ?? derived.glucose,
      };

      broadcast({ type: 'vitals', data: [payload] });
      return sendJSON(res, { success: true, data: payload }, 201);
    }

    return sendJSON(res, { success: false, error: 'Method not allowed' }, 405);
  }

  if (seg === 'models') {
    if (method !== 'GET') return sendJSON(res, { success: false, error: 'Method not allowed' }, 405);
    const data = await MLModel.find().sort({ createdAt: -1 }).lean();
    return sendJSON(res, { success: true, data: data.map(formatModel) });
  }

  if (seg === 'diagnoses') {
    if (method !== 'GET') return sendJSON(res, { success: false, error: 'Method not allowed' }, 405);
    return sendJSON(res, { success: true, data: diagnoses });
  }

  if (seg === 'messages') {
    if (method === 'GET') {
      const data = await Message.find().sort({ timestamp: -1 }).lean();
      return sendJSON(res, { success: true, data: data.map(formatMessage) });
    }

    if (method === 'POST') {
      const body = await readBody(req);
      if (!body.from && !body.sender) {
        return sendJSON(res, { success: false, error: 'sender is required' }, 400);
      }
      if (!body.to && !body.receiver) {
        return sendJSON(res, { success: false, error: 'receiver is required' }, 400);
      }
      if (!body.text && !body.message) {
        return sendJSON(res, { success: false, error: 'message is required' }, 400);
      }

      const message = await Message.create({
        sender: body.sender || body.from,
        receiver: body.receiver || body.to,
        message: body.message || body.text,
        read: Boolean(body.read),
        timestamp: body.timestamp ? new Date(body.timestamp) : new Date(),
      });

      const payload = formatMessage(message);
      broadcast({ type: 'message', data: payload });
      return sendJSON(res, { success: true, data: payload }, 201);
    }

    return sendJSON(res, { success: false, error: 'Method not allowed' }, 405);
  }

  if (seg === 'alerts') {
    const acknowledgeMatch = rest.match(/^\/([a-fA-F0-9]{24})\/acknowledge$/);

    if (method === 'POST' && acknowledgeMatch) {
      const alert = await Alert.findByIdAndUpdate(
        acknowledgeMatch[1],
        { acknowledged: true },
        { new: true }
      );

      if (!alert) return sendJSON(res, { success: false, message: 'Not found' }, 404);
      broadcast({ type: 'stats', data: await getStats() });
      return sendJSON(res, { success: true, message: 'Alert acknowledged', data: formatAlert(alert) });
    }

    if (method === 'GET' && (rest === '/' || rest === '')) {
      const filter = {};
      if (query.type) filter.type = query.type;
      if (query.ack !== undefined) filter.acknowledged = query.ack === 'true';

      const alerts = await Alert.find(filter).populate('patientId', 'patientCode').sort({ createdAt: -1 }).lean();
      const formatted = alerts.map(formatAlert);
      return sendJSON(res, {
        success: true,
        data: formatted,
        unread: formatted.filter(alert => !alert.acknowledged).length,
      });
    }

    if (method === 'POST' && (rest === '/' || rest === '')) {
      const body = await readBody(req);
      if (!isValidObjectId(body.patientId)) {
        return sendJSON(res, { success: false, error: 'Valid patientId is required' }, 400);
      }

      const patient = await Patient.findById(body.patientId);
      if (!patient) return sendJSON(res, { success: false, error: 'Patient not found' }, 404);

      const alert = await Alert.create({
        patientId: patient._id,
        type: body.type || 'info',
        message: body.message || body.msg,
        acknowledged: Boolean(body.acknowledged),
        createdAt: body.createdAt ? new Date(body.createdAt) : new Date(),
      });

      const payload = formatAlert(alert, patient.patientCode);
      broadcast({ type: 'alert', data: payload });
      return sendJSON(res, { success: true, data: payload }, 201);
    }

    return sendJSON(res, { success: false, error: 'Not found' }, 404);
  }

  if (seg === 'patients') {
    if (method === 'POST' && rest === '/discharge') {
      const body = await readBody(req);
      const result = await patientsController.dischargePatient({
        patientId: body.patientId,
        dischargeSummary: body.dischargeSummary || {
          diagnosis: body.diagnosis,
          treatment: body.treatment,
          doctorNotes: body.doctorNotes,
        },
      });

      const patientPayload = formatPatient(result.patient);
      const bedPayload = result.bed;
      const alert = await Alert.create({
        patientId: result.patient._id,
        type: 'info',
        message: `Patient discharged: ${result.patient.name} -> ${bedPayload.bedNumber}`,
        acknowledged: false,
        createdAt: new Date(),
      });

      broadcast({ type: 'alert', data: formatAlert(alert, result.patient.patientCode) });
      broadcast({
        type: 'patient-discharge',
        data: {
          patient: patientPayload,
          bed: bedPayload,
          occupancy: result.occupancy,
          wardStats: result.wardStats,
        },
      });
      broadcast({ type: 'stats', data: await getStats() });

      return sendJSON(res, {
        success: true,
        message: 'Patient discharged successfully',
        data: {
          patient: patientPayload,
          bed: bedPayload,
          occupancy: result.occupancy,
          wardStats: result.wardStats,
        },
      });
    }

    const vitalsMatch = rest.match(/^\/([a-fA-F0-9]{24})\/vitals$/);
    if (method === 'GET' && vitalsMatch) {
      const patient = await Patient.findById(vitalsMatch[1]);
      if (!patient) return sendJSON(res, { success: false, error: 'Patient not found' }, 404);

      let vital = await Vital.findOne({ patientId: patient._id }).sort({ timestamp: -1 });
      if (!vital) vital = await Vital.create(buildVitalsPayload(patient._id, patient.risk));
      const derived = buildDerivedVitals(patient.risk);

      return sendJSON(res, {
        success: true,
        data: {
          ...formatVital(vital),
          ...derived,
        },
      });
    }

    const idMatch = rest.match(/^\/([a-fA-F0-9]{24})$/);
    if (method === 'GET' && idMatch) {
      const patient = await Patient.findById(idMatch[1]).populate('bedId', 'bedNumber ward');
      if (!patient) return sendJSON(res, { success: false, error: 'Patient not found' }, 404);
      return sendJSON(res, { success: true, data: formatPatient(patient) });
    }

    if (method === 'PUT' && idMatch) {
      const body = await readBody(req);
      const update = {};

      ['name', 'gender', 'diagnosis', 'ward', 'risk', 'admissionStatus'].forEach(field => {
        if (body[field] !== undefined) update[field] = field === 'risk' ? normalizeRisk(body[field]) : body[field];
      });
      if (body.age !== undefined) update.age = Number(body.age);
      if (body.admittedDate) update.admittedDate = new Date(body.admittedDate);
      if (body.patientId !== undefined) {
        const normalizedPatientId = String(body.patientId || '').trim().toUpperCase();
        if (!/^P\d+$/.test(normalizedPatientId)) {
          return sendJSON(res, { success: false, error: 'patientId must be in format P001' }, 400);
        }
        update.patientId = normalizedPatientId;
      }
      if (body.bedId !== undefined) {
        update.bedId = isValidObjectId(body.bedId) ? body.bedId : null;
      }
      if (body.password !== undefined) {
        if (String(body.password).trim().length < 6) {
          return sendJSON(res, { success: false, error: 'password must be at least 6 characters' }, 400);
        }
        update.password = await bcrypt.hash(String(body.password), 12);
      }

      if (update.patientId) update.patientCode = String(update.patientId).trim().toUpperCase();

      const patient = await Patient.findByIdAndUpdate(idMatch[1], update, {
        new: true,
        runValidators: true,
      });

      if (!patient) return sendJSON(res, { success: false, error: 'Not found' }, 404);
      return sendJSON(res, { success: true, data: formatPatient(patient) });
    }

    if (method === 'GET' && (rest === '/' || rest === '')) {
      const dbQuery = {};
      if (query.risk) dbQuery.risk = normalizeRisk(query.risk);
      if (query.ward) dbQuery.ward = new RegExp(`^${query.ward}$`, 'i');

      let patients = await Patient.find(dbQuery).populate('bedId', 'bedNumber ward').sort({ admittedDate: -1 });
      let formatted = patients.map(formatPatient);

      if (query.q) {
        const needle = query.q.toLowerCase();
        formatted = formatted.filter(patient =>
          patient.name.toLowerCase().includes(needle) ||
          patient.id.toLowerCase().includes(needle) ||
          patient._id.toLowerCase().includes(needle) ||
          (patient.diagnosis || '').toLowerCase().includes(needle)
        );
      }

      return sendJSON(res, { success: true, data: formatted, total: formatted.length });
    }

    if (method === 'DELETE' && idMatch) {
      const patient = await Patient.findById(idMatch[1]);
      if (!patient) return sendJSON(res, { success: false, error: 'Patient not found' }, 404);

      if (patient.bedId) {
        await Bed.findByIdAndUpdate(patient.bedId, {
          status: 'available',
          patientId: null,
          assignedAt: null,
          dischargedAt: new Date(),
        });
      }

      await Patient.deleteOne({ _id: patient._id });
      broadcast({ type: 'stats', data: await getStats() });
      return sendJSON(res, { success: true, message: 'Patient deleted successfully' });
    }

    if (method === 'POST' && (rest === '/' || rest === '')) {
      const body = await readBody(req);
      if (!body.name || body.age === undefined || !body.ward) {
        return sendJSON(res, { success: false, error: 'name, age, and ward are required' }, 400);
      }

      const availableBed = await Bed.findOne({
        ward: body.ward,
        status: 'available',
        patientId: null,
      }).sort({ bedNumber: 1 }).lean();

      if (!availableBed) {
        return sendJSON(res, { success: false, error: `No available beds in ward ${body.ward}` }, 409);
      }

      let patient;
      let assigned;

      try {
        const generatedPatientId = await generatePatientCode();
        const password = String(body.password || DEFAULT_PATIENT_PASSWORD);
        if (password.trim().length < 6) {
          return sendJSON(res, { success: false, error: 'password must be at least 6 characters' }, 400);
        }

        patient = await Patient.create({
          patientId: generatedPatientId,
          patientCode: generatedPatientId,
          name: body.name,
          password,
          role: 'patient',
          age: Number(body.age),
          gender: body.gender || 'unknown',
          diagnosis: body.diagnosis || '',
          ward: body.ward,
          bedId: null,
          risk: normalizeRisk(body.risk),
          admittedDate: body.admittedDate ? new Date(body.admittedDate) : new Date(),
          admissionStatus: 'admitted',
        });

        assigned = await bedsController.assignBedToPatient({
          patientId: patient._id,
          ward: body.ward,
        });
      } catch (error) {
        if (patient?._id) {
          await Patient.deleteOne({ _id: patient._id }).catch(() => { });
        }
        throw error;
      }

      const admissionAlertType =
        patient.risk === 'critical' ? 'critical' :
          patient.risk === 'high' ? 'warning' : 'info';

      const alert = await Alert.create({
        patientId: patient._id,
        type: admissionAlertType,
        message: `New patient admitted: ${patient.name} -> ${patient.ward} � Bed ${assigned.bed.bedNumber}`,
        acknowledged: false,
        createdAt: new Date(),
      });

      broadcast({ type: 'alert', data: formatAlert(alert, patient.patientCode) });
      broadcast({ type: 'stats', data: await getStats() });
      return sendJSON(res, {
        success: true,
        data: {
          ...formatPatient(assigned.patient),
          assignedBed: assigned.bed,
        },
      }, 201);
    }

    return sendJSON(res, { success: false, error: 'Not found' }, 404);
  }

  return sendJSON(res, { success: false, error: 'Unknown API route' }, 404);
}

const server = http.createServer(async (req, res) => {
  const u = new URL(req.url, 'http://localhost');
  const pathname = u.pathname;
  const method = req.method.toUpperCase();
  const query = Object.fromEntries(u.searchParams.entries());

  if (method === 'OPTIONS') {
    res.writeHead(204, addSecurityHeaders({
      'Access-Control-Allow-Methods': 'GET,POST,PUT,DELETE,OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type,Authorization',
    }));
    return res.end();
  }

  if (pathname === '/api/patient/login' && method === 'POST') {
    return handleRateLimitedLogin(req, res, 'patient-login', trackedSendJSON =>
      authController.patientLogin(req, res, { readBody, sendJSON: trackedSendJSON, setAuthCookie })
    );
  }

  if ((pathname === '/api/admin/login' || pathname === '/api/auth/login') && method === 'POST') {
    return handleRateLimitedLogin(req, res, 'admin-login', trackedSendJSON =>
      authController.adminLogin(req, res, { readBody, sendJSON: trackedSendJSON, setAuthCookie })
    );
  }

  if (pathname === '/api/auth/check' && method === 'GET') {
    if (!ensureAuthenticated(req, res)) return;
    return sendJSON(res, { success: true, user: req.user });
  }

  if (pathname === '/api/auth/logout' && method === 'POST') {
    clearAuthCookie(res);
    return sendJSON(res, { success: true, message: 'Logged out' });
  }

  if (pathname === '/api/patient/me' && method === 'GET') {
    if (!ensureAuthenticated(req, res)) return;
    if (!ensurePatient(req, res)) return;

    return authController.getPatientMe(req, res, { sendJSON }).catch(error => {
      console.error('[PATIENT ME]', error);
      const status = error.name === 'ValidationError' ? 400 : 500;
      sendJSON(res, { success: false, error: error.message || 'Internal server error' }, status);
    });
  }

  if (pathname.startsWith('/api/')) {
    // Global API rate limiting
    if (isApiRateLimited(req)) {
      return sendJSON(res, { success: false, error: 'Too many requests. Please slow down.' }, 429);
    }

    if (!ensureAuthenticated(req, res)) return;
    if (!ensureAdmin(req, res)) return;

    const parts = pathname.split('/');
    const seg = parts[2] || '';
    const rest = '/' + parts.slice(3).join('/');

    return handleAPI(method, seg, rest, query, req, res).catch(error => {
      console.error('[API]', error);
      const status = error.name === 'ValidationError' ? 400 : (error.statusCode || 500);
      sendJSON(res, { success: false, error: error.message || 'Internal server error' }, status);
    });
  }

  let filePath = path.join(PUBLIC, pathname === '/' ? 'index.html' : pathname.slice(1));
  if (!path.extname(filePath)) filePath += '.html';

  // Security: prevent path traversal (e.g. ../../etc/passwd)
  const resolvedFile = path.resolve(filePath);
  if (!resolvedFile.startsWith(path.resolve(PUBLIC) + path.sep) && resolvedFile !== path.resolve(PUBLIC)) {
    res.writeHead(403, addSecurityHeaders({ 'Content-Type': 'text/plain' }));
    return res.end('Forbidden');
  }

  fs.readFile(resolvedFile, (error, data) => {
    if (error) {
      res.writeHead(404, addSecurityHeaders({ 'Content-Type': 'text/plain' }));
      return res.end('Not found');
    }
    res.writeHead(200, addSecurityHeaders({ 'Content-Type': MIME[path.extname(resolvedFile)] || 'application/octet-stream' }));
    return res.end(data);
  });
});

const wsClients = new Set();

server.on('upgrade', (req, socket) => {
  if (req.url !== '/ws') {
    socket.destroy();
    return;
  }

  const accept = crypto.createHash('sha1')
    .update((req.headers['sec-websocket-key'] || '') + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11')
    .digest('base64');

  socket.write(
    'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n' +
    `Sec-WebSocket-Accept: ${accept}\r\n\r\n`
  );

  socket.setTimeout(0);
  socket.setNoDelay(true);
  wsClients.add(socket);
  socket.on('close', () => wsClients.delete(socket));
  socket.on('error', () => wsClients.delete(socket));
});

function broadcast(data) {
  if (!wsClients.size) return;

  const payload = Buffer.from(JSON.stringify(data));
  const len = payload.length;
  let header;

  if (len < 126) {
    header = Buffer.alloc(2);
    header[0] = 0x81;
    header[1] = len;
  } else {
    header = Buffer.alloc(4);
    header[0] = 0x81;
    header[1] = 126;
    header.writeUInt16BE(len, 2);
  }

  const frame = Buffer.concat([header, payload]);
  wsClients.forEach(socket => {
    try {
      socket.write(frame);
    } catch { }
  });
}

setInterval(async () => {
  try {
    if (!wsClients.size) return;
    const patients = await Patient.find({ admissionStatus: 'admitted' }, '_id risk').limit(6).lean();
    const updates = await Promise.all(
      patients.map(async patient => {
        const generated = buildVitalsPayload(patient._id, patient.risk);
        const vital = await Vital.create(generated);
        return {
          ...formatVital(vital),
          ...buildDerivedVitals(patient.risk),
          bp: vital.bloodPressure,
          spo2: vital.oxygenLevel,
          temp: Number(vital.temperature).toFixed(1),
        };
      })
    );
    broadcast({ type: 'vitals', data: updates });
  } catch (error) {
    console.error('[WS vitals]', error.message);
  }
}, 2000);

setInterval(async () => {
  try {
    if (!wsClients.size) return;
    broadcast({ type: 'stats', data: await getStats() });
  } catch (error) {
    console.error('[WS stats]', error.message);
  }
}, 5000);

setInterval(async () => {
  try {
    const patientCount = await Patient.countDocuments({ admissionStatus: 'admitted' });
    if (!patientCount || Math.random() > 0.35) return;

    const randomOffset = Math.floor(Math.random() * patientCount);
    const patient = await Patient.findOne({ admissionStatus: 'admitted' }).skip(randomOffset);
    if (!patient) return;

    const messages = ['Medication due', 'Vitals trending - review', 'Lab results updated', 'Nursing note added'];
    const alert = await Alert.create({
      patientId: patient._id,
      type: Math.random() > 0.5 ? 'warning' : 'info',
      message: `${messages[Math.floor(Math.random() * messages.length)]} - ${patient.name}`,
      acknowledged: false,
      createdAt: new Date(),
    });

    const payload = formatAlert(alert, patient.patientCode);
    broadcast({ type: 'alert', data: payload });
  } catch (error) {
    console.error('[WS alerts]', error.message);
  }
}, 20000);

async function start() {
  // ── Security: validate JWT secret at startup ────────────────────────────
  const jwtSecret = process.env.JWT_SECRET;
  if (!jwtSecret || jwtSecret === DEV_INSECURE_JWT_SECRET) {
    const msg = [
      '',
      '╔══════════════════════════════════════════════════════════╗',
      '║  ⚠️  SECURITY WARNING                                    ║',
      '║  JWT_SECRET is not set or uses the insecure default.     ║',
      '║  Set a strong secret before deploying to production:     ║',
      '║  $env:JWT_SECRET="<long-random-secret>"                  ║',
      '╚══════════════════════════════════════════════════════════╝',
      '',
    ].join('\n');
    console.warn(msg);
    if (process.env.NODE_ENV === 'production') {
      console.error('[FATAL] Cannot start in production without a secure JWT_SECRET.');
      process.exit(1);
    }
  }

  try {
    await connectDB();
    await seedDatabase();
    await ensurePatientCodes();
    await ensureAdminAccount();
    await bedsController.ensureBedInventory(seedData.beds);

    server.listen(PORT, '0.0.0.0', () => {
      console.log(`MongoDB connected: healthcareDB`);
      console.log(`MediAI OPS -> http://localhost:${PORT}`);
      console.log(`REST API   -> http://localhost:${PORT}/api`);
      console.log(`WebSocket  -> ws://localhost:${PORT}/ws`);
    });
  } catch (error) {
    console.error('Failed to start server:', error.message);
    process.exit(1);
  }
}

start();






