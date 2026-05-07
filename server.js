require('dotenv').config();
const express    = require('express');
const mongoose   = require('mongoose');
const cors       = require('cors');
const crypto     = require('crypto');
const path       = require('path');

const User = require('../src/models/User');
const Ride = require('../src/models/Ride');
const { RIDE_STATUS, ADMIN_IDS } = require('../src/constants');

const app  = express();
const PORT = process.env.PORT || 3000;

app.use(cors());
app.use(express.json());

// Mini App statik fayllarini serve qilish
app.use(express.static(path.join(__dirname, 'miniapp')));

// ─── Telegram WebApp ma'lumotlarini tekshirish ────────────────────────────────
function verifyTelegramWebApp(initData) {
    if (!initData) return null;
    try {
        const params   = new URLSearchParams(initData);
        const hash     = params.get('hash');
        params.delete('hash');
        const arr      = [...params.entries()].sort(([a], [b]) => a.localeCompare(b));
        const dataStr  = arr.map(([k, v]) => `${k}=${v}`).join('\n');
        const secret   = crypto.createHmac('sha256', 'WebAppData')
            .update(process.env.BOT_TOKEN).digest();
        const sig      = crypto.createHmac('sha256', secret)
            .update(dataStr).digest('hex');
        if (sig !== hash) return null;
        const user = JSON.parse(params.get('user') || '{}');
        return user;
    } catch {
        return null;
    }
}

// ─── Auth middleware ──────────────────────────────────────────────────────────
async function auth(req, res, next) {
    const initData = req.headers['x-telegram-init-data'];
    // Development mode — initData bo'lmasa skip
    if (process.env.NODE_ENV === 'development' && !initData) {
        const devId = Number(req.headers['x-dev-id'] || '0');
        if (devId) {
            req.telegramUser = { id: devId };
            const user = await User.findOne({ telegramId: devId });
            if (user) { req.dbUser = user; return next(); }
        }
        return res.status(401).json({ error: 'Unauthorized' });
    }

    const telegramUser = verifyTelegramWebApp(initData);
    if (!telegramUser) return res.status(401).json({ error: 'Invalid Telegram data' });

    const user = await User.findOne({ telegramId: telegramUser.id });
    if (!user) return res.status(404).json({ error: 'User not found. Please start the bot first.' });
    if (user.isBlocked) return res.status(403).json({ error: 'You are blocked.' });

    req.telegramUser = telegramUser;
    req.dbUser = user;
    next();
}

function adminAuth(req, res, next) {
    if (!ADMIN_IDS.includes(req.dbUser.telegramId)) {
        return res.status(403).json({ error: 'Admin only' });
    }
    next();
}

// ═══════════════════════════════════════════════════════════════════════════════
// API ROUTES
// ═══════════════════════════════════════════════════════════════════════════════

// GET /api/me — profil
app.get('/api/me', auth, async (req, res) => {
    const ridesCount = await Ride.countDocuments({
        $or: [{ passenger: req.dbUser._id }, { driver: req.dbUser._id }],
        status: RIDE_STATUS.COMPLETED,
    });
    res.json({ ...req.dbUser.toObject(), completedRides: ridesCount, isAdmin: ADMIN_IDS.includes(req.dbUser.telegramId) });
});

// GET /api/rides/active — aktiv buyurtma
app.get('/api/rides/active', auth, async (req, res) => {
    const query = req.dbUser.role === 'driver'
        ? { driver: req.dbUser._id, status: { $in: [RIDE_STATUS.ACCEPTED, RIDE_STATUS.IN_PROGRESS] } }
        : { passenger: req.dbUser._id, status: { $in: [RIDE_STATUS.PENDING, RIDE_STATUS.ACCEPTED, RIDE_STATUS.IN_PROGRESS] } };

    const ride = await Ride.findOne(query)
        .populate('driver',    'firstName lastName phoneNumber')
        .populate('passenger', 'firstName lastName phoneNumber district');
    res.json(ride || null);
});

// GET /api/rides/history — tarix
app.get('/api/rides/history', auth, async (req, res) => {
    const field = req.dbUser.role === 'driver' ? 'driver' : 'passenger';
    const rides = await Ride.find({ [field]: req.dbUser._id })
        .sort({ createdAt: -1 })
        .limit(20)
        .populate('driver',    'firstName phoneNumber')
        .populate('passenger', 'firstName phoneNumber')
        .lean();
    res.json(rides);
});

// POST /api/rides — yangi buyurtma (yo'lovchi)
app.post('/api/rides', auth, async (req, res) => {
    if (req.dbUser.role !== 'passenger') return res.status(403).json({ error: 'Passengers only' });

    const existing = await Ride.findOne({
        passenger: req.dbUser._id,
        status: { $in: [RIDE_STATUS.PENDING, RIDE_STATUS.ACCEPTED, RIDE_STATUS.IN_PROGRESS] },
    });
    if (existing) return res.status(400).json({ error: 'You already have an active ride' });

    const { from, to } = req.body;
    if (!from || !to) return res.status(400).json({ error: 'from and to are required' });

    const ride = await Ride.create({
        passenger:    req.dbUser._id,
        from,
        to,
        fromDistrict: req.dbUser.district,
        status:       RIDE_STATUS.PENDING,
    });

    res.json(ride);
});

// DELETE /api/rides/:id — bekor qilish
app.delete('/api/rides/:id', auth, async (req, res) => {
    const ride = await Ride.findOne({
        _id: req.params.id,
        passenger: req.dbUser._id,
        status: { $in: [RIDE_STATUS.PENDING, RIDE_STATUS.ACCEPTED] },
    });
    if (!ride) return res.status(404).json({ error: 'Ride not found' });
    ride.status = RIDE_STATUS.CANCELLED;
    await ride.save();
    res.json({ success: true });
});

// GET /api/rides/pending — haydovchi uchun kutayotgan buyurtmalar
app.get('/api/rides/pending', auth, async (req, res) => {
    if (req.dbUser.role !== 'driver') return res.status(403).json({ error: 'Drivers only' });
    const rides = await Ride.find({ status: RIDE_STATUS.PENDING })
        .populate('passenger', 'firstName phoneNumber district')
        .sort({ createdAt: -1 })
        .limit(20)
        .lean();
    res.json(rides);
});

// POST /api/rides/:id/accept — qabul qilish
app.post('/api/rides/:id/accept', auth, async (req, res) => {
    if (req.dbUser.role !== 'driver') return res.status(403).json({ error: 'Drivers only' });

    const ride = await Ride.findById(req.params.id).populate('passenger');
    if (!ride || ride.status !== RIDE_STATUS.PENDING)
        return res.status(400).json({ error: 'Ride not available' });

    ride.status     = RIDE_STATUS.ACCEPTED;
    ride.driver     = req.dbUser._id;
    ride.acceptedAt = new Date();
    await ride.save();
    res.json(ride);
});

// POST /api/rides/:id/complete — yakunlash
app.post('/api/rides/:id/complete', auth, async (req, res) => {
    const ride = await Ride.findOne({
        _id: req.params.id,
        driver: req.dbUser._id,
        status: RIDE_STATUS.ACCEPTED,
    }).populate('passenger');
    if (!ride) return res.status(404).json({ error: 'Ride not found' });

    ride.status      = RIDE_STATUS.COMPLETED;
    ride.completedAt = new Date();
    await ride.save();

    await User.findByIdAndUpdate(req.dbUser._id,       { $inc: { totalRides: 1 } });
    await User.findByIdAndUpdate(ride.passenger._id,   { $inc: { totalRides: 1 } });

    res.json({ success: true });
});

// ─── ADMIN ROUTES ─────────────────────────────────────────────────────────────

// GET /api/admin/stats
app.get('/api/admin/stats', auth, adminAuth, async (req, res) => {
    const today = new Date(); today.setHours(0,0,0,0);

    const [totalUsers, drivers, passengers, blocked,
           totalRides, completed, pending, cancelled,
           todayRides, todayUsers] = await Promise.all([
        User.countDocuments(),
        User.countDocuments({ role: 'driver' }),
        User.countDocuments({ role: 'passenger' }),
        User.countDocuments({ isBlocked: true }),
        Ride.countDocuments(),
        Ride.countDocuments({ status: RIDE_STATUS.COMPLETED }),
        Ride.countDocuments({ status: RIDE_STATUS.PENDING }),
        Ride.countDocuments({ status: RIDE_STATUS.CANCELLED }),
        Ride.countDocuments({ createdAt: { $gte: today } }),
        User.countDocuments({ createdAt: { $gte: today } }),
    ]);

    res.json({ totalUsers, drivers, passengers, blocked, totalRides, completed, pending, cancelled, todayRides, todayUsers });
});

// GET /api/admin/users
app.get('/api/admin/users', auth, adminAuth, async (req, res) => {
    const { search, role, page = 1 } = req.query;
    const filter = {};
    if (role) filter.role = role;
    if (search) filter.$or = [
        { firstName: new RegExp(search, 'i') },
        { username:  new RegExp(search, 'i') },
        { phoneNumber: new RegExp(search, 'i') },
    ];
    const users = await User.find(filter).sort({ createdAt: -1 }).skip((page-1)*20).limit(20).lean();
    const total = await User.countDocuments(filter);
    res.json({ users, total });
});

// GET /api/admin/rides
app.get('/api/admin/rides', auth, adminAuth, async (req, res) => {
    const { status, page = 1 } = req.query;
    const filter = status ? { status } : {};
    const rides = await Ride.find(filter)
        .populate('passenger', 'firstName phoneNumber')
        .populate('driver',    'firstName phoneNumber')
        .sort({ createdAt: -1 })
        .skip((page-1)*20).limit(20).lean();
    const total = await Ride.countDocuments(filter);
    res.json({ rides, total });
});

// PATCH /api/admin/users/:id
app.patch('/api/admin/users/:id', auth, adminAuth, async (req, res) => {
    const allowed = ['role', 'isBlocked'];
    const update  = {};
    allowed.forEach(k => { if (req.body[k] !== undefined) update[k] = req.body[k]; });
    const user = await User.findByIdAndUpdate(req.params.id, update, { new: true });
    if (!user) return res.status(404).json({ error: 'User not found' });
    res.json(user);
});

// ─── DB + Start ───────────────────────────────────────────────────────────────
mongoose.connect(process.env.MONGODB_URI)
    .then(() => {
        console.log('✅ MongoDB ulandi');
        app.listen(PORT, () => console.log(`🌐 Mini App server: http://localhost:${PORT}`));
    })
    .catch(err => { console.error('❌ DB xato:', err); process.exit(1); });