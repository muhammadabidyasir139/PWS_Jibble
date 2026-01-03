require('dotenv').config();
const express = require('express');
const axios = require('axios');
const path = require('path');
const session = require('express-session');
const bcrypt = require('bcrypt');
const crypto = require('crypto');
const { User, ApiKey } = require('./models');

const app = express();
const PORT = process.env.PORT || 3000;

// Middleware Setup
app.set('view engine', 'ejs');
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(express.static(path.join(__dirname, 'public')));
app.use(session({
    secret: 'jibble_pws_secret_key_change_this',
    resave: false,
    saveUninitialized: false,
    cookie: { secure: false } // Set true if using HTTPS
}));

// Jibble API Configuration
const JIBBLE_API_BASE_URL = 'https://workspace.prod.jibble.io/v1';
const JIBBLE_AUTH_API_BASE_URL = 'https://authorization.prod.jibble.io/v1';
const JIBBLE_TIME_TRACKING_URL = 'https://time-tracking.prod.jibble.io/v1';
const JIBBLE_AUTH_URL = 'https://auth.prod.jibble.io/connect/token';

// --- Authentication Middleware ---

const isAuthenticated = (req, res, next) => {
    if (req.session.userId) {
        return next();
    }
    res.redirect('/auth/login');
};

const isAdmin = (req, res, next) => {
    if (req.session.userId && req.session.role === 'admin') {
        return next();
    }
    res.status(403).send('Access Denied: Admins only');
};

const validateApiKey = async (req, res, next) => {
    const apiKey = req.headers['x-api-key'];
    
    if (!apiKey) {
        return res.status(401).json({ error: 'Missing API Key in x-api-key header' });
    }

    try {
        const keyRecord = await ApiKey.findOne({ 
            where: { key: apiKey, status: 'active' },
            include: [{ model: User, as: 'user' }]
        });

        if (!keyRecord) {
            return res.status(403).json({ error: 'Invalid or inactive API Key' });
        }

        // Attach user info to request if needed
        req.apiUser = keyRecord.user;
        next();
    } catch (error) {
        console.error('API Key Validation Error:', error);
        res.status(500).json({ error: 'Internal Server Error' });
    }
};

// --- Jibble Auth Logic ---

let accessToken = null;
let tokenExpiry = null;

async function getAccessToken() {
    if (accessToken && tokenExpiry && new Date() < tokenExpiry) {
        return accessToken;
    }

    try {
        const response = await axios.post(JIBBLE_AUTH_URL, {
            grant_type: 'client_credentials',
            client_id: process.env.JIBBLE_CLIENT_ID,
            client_secret: process.env.JIBBLE_CLIENT_SECRET
        }, {
            headers: { 'Content-Type': 'application/x-www-form-urlencoded' }
        });

        accessToken = response.data.access_token;
        tokenExpiry = new Date(new Date().getTime() + (response.data.expires_in - 60) * 1000);
        console.log('New access token obtained');
        return accessToken;
    } catch (error) {
        console.error('Error getting access token:', error.response ? error.response.data : error.message);
        throw new Error('Failed to authenticate with Jibble');
    }
}

async function withJibbleAuth(req, res, next) {
    try {
        req.jibbleToken = await getAccessToken();
        next();
    } catch (error) {
        res.status(500).json({ error: 'Authentication failed', details: error.message });
    }
}

// --- Web Routes (UI) ---

app.get('/', (req, res) => {
    if (req.session.userId) {
        return res.redirect('/dashboard');
    }
    res.redirect('/auth/login');
});

// Auth Routes
app.get('/auth/login', (req, res) => res.render('login', { error: null }));
app.post('/auth/login', async (req, res) => {
    const { username, password } = req.body;
    try {
        const user = await User.findOne({ where: { username } });
        if (!user || !await bcrypt.compare(password, user.password)) {
            return res.render('login', { error: 'Invalid credentials' });
        }
        req.session.userId = user.id;
        req.session.username = user.username;
        req.session.role = user.role;
        res.redirect(user.role === 'admin' ? '/admin' : '/dashboard');
    } catch (error) {
        res.render('login', { error: 'Login failed' });
    }
});

app.get('/auth/register', (req, res) => res.render('register', { error: null }));
app.post('/auth/register', async (req, res) => {
    const { username, password } = req.body;
    try {
        const hashedPassword = await bcrypt.hash(password, 10);
        await User.create({ username, password: hashedPassword });
        res.redirect('/auth/login');
    } catch (error) {
        res.render('register', { error: 'Username already exists or invalid data' });
    }
});

app.get('/auth/logout', (req, res) => {
    req.session.destroy(() => res.redirect('/auth/login'));
});

// Dashboard
app.get('/dashboard', isAuthenticated, async (req, res) => {
    if (req.session.role === 'admin') return res.redirect('/admin');
    try {
        const user = await User.findByPk(req.session.userId);
        const apiKeys = await ApiKey.findAll({ where: { userId: req.session.userId } });
        res.render('dashboard', { user, apiKeys });
    } catch (error) {
        res.status(500).send('Error loading dashboard');
    }
});

app.post('/generate-key', isAuthenticated, async (req, res) => {
    try {
        const key = crypto.randomBytes(32).toString('hex');
        await ApiKey.create({ key, userId: req.session.userId });
        res.redirect('/dashboard');
    } catch (error) {
        res.status(500).send('Error generating key');
    }
});

// Admin Routes
app.get('/admin', isAuthenticated, isAdmin, async (req, res) => {
    try {
        const users = await User.findAll({
            include: [{ model: ApiKey, as: 'apiKeys' }]
        });
        res.render('admin_dashboard', { users, user: req.session });
    } catch (error) {
        res.status(500).send('Error loading admin dashboard');
    }
});

app.get('/admin/create-key', isAuthenticated, isAdmin, async (req, res) => {
    const users = await User.findAll();
    res.render('admin_create_key', { users });
});

app.post('/admin/create-key', isAuthenticated, isAdmin, async (req, res) => {
    const { userId, customKey } = req.body;
    try {
        const key = customKey || crypto.randomBytes(32).toString('hex');
        await ApiKey.create({ key, userId });
        res.redirect('/admin');
    } catch (error) {
        res.status(500).send('Error creating key');
    }
});

// Profile Routes
app.get('/profile', isAuthenticated, async (req, res) => {
    const user = await User.findByPk(req.session.userId);
    res.render('profile', { user, success: null });
});

app.post('/profile', isAuthenticated, async (req, res) => {
    const { username, password } = req.body;
    try {
        const user = await User.findByPk(req.session.userId);
        user.username = username;
        if (password) {
            user.password = await bcrypt.hash(password, 10);
        }
        await user.save();
        req.session.username = username; // Update session
        res.render('profile', { user, success: 'Profile updated successfully' });
    } catch (error) {
        res.status(500).send('Error updating profile');
    }
});

// Documentation Route
app.get('/docs', (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'docs.html'));
});

// --- API Endpoints (Protected by API Key) ---

// Apply validateApiKey to all /pws routes
app.use('/pws', validateApiKey);

// 1. Get Holidays
app.get('/pws/getHolidays', withJibbleAuth, async (req, res) => {
    try {
        const params = req.query;
        const response = await axios.get(`${JIBBLE_API_BASE_URL}/CalendarDays`, {
            headers: { Authorization: `Bearer ${req.jibbleToken}`, Accept: 'application/json' },
            params: params
        });
        res.json(response.data);
    } catch (error) {
        res.status(error.response ? error.response.status : 500).json({ error: 'Failed to fetch holidays', details: error.response?.data });
    }
});

// 2. Add Holiday
app.post('/pws/addHoliday', withJibbleAuth, async (req, res) => {
    try {
        const { name, date, calendarId } = req.body;
        const response = await axios.post(`${JIBBLE_API_BASE_URL}/CalendarDays`, { name, date, calendarId }, {
            headers: { Authorization: `Bearer ${req.jibbleToken}`, 'Content-Type': 'application/json' }
        });
        res.status(201).json(response.data);
    } catch (error) {
        res.status(error.response ? error.response.status : 500).json({ error: 'Failed to add holiday', details: error.response?.data });
    }
});

// 3. Delete Holiday
app.delete('/pws/deleteHoliday/:id', withJibbleAuth, async (req, res) => {
    try {
        const { id } = req.params;
        await axios.delete(`${JIBBLE_API_BASE_URL}/CalendarDays(${id})`, {
            headers: { Authorization: `Bearer ${req.jibbleToken}` }
        });
        res.status(200).json({ message: `Holiday with ID ${id} deleted successfully` });
    } catch (error) {
        res.status(error.response ? error.response.status : 500).json({ error: 'Failed to delete holiday', details: error.response?.data });
    }
});

// 4. Get Organizations
app.get('/pws/getOrganizations', withJibbleAuth, async (req, res) => {
    try {
        const response = await axios.get(`${JIBBLE_API_BASE_URL}/Organizations`, {
            headers: { Authorization: `Bearer ${req.jibbleToken}`, Accept: 'application/json' }
        });
        res.json(response.data);
    } catch (error) {
        res.status(error.response ? error.response.status : 500).json({ error: 'Failed to fetch organizations', details: error.response?.data });
    }
});

// 5. Get Positions
app.get('/pws/getPositions', withJibbleAuth, async (req, res) => {
    try {
        const response = await axios.get(`${JIBBLE_API_BASE_URL}/Positions`, {
            headers: { Authorization: `Bearer ${req.jibbleToken}`, Accept: 'application/json' }
        });
        res.json(response.data);
    } catch (error) {
        res.status(error.response ? error.response.status : 500).json({ error: 'Failed to fetch positions', details: error.response?.data });
    }
});

// 6. Create Position
app.post('/pws/createPosition', withJibbleAuth, async (req, res) => {
    try {
        const { name } = req.body;
        const response = await axios.post(`${JIBBLE_API_BASE_URL}/Positions`, { name }, {
            headers: { Authorization: `Bearer ${req.jibbleToken}`, 'Content-Type': 'application/json' }
        });
        res.status(201).json(response.data);
    } catch (error) {
        res.status(error.response ? error.response.status : 500).json({ error: 'Failed to create position', details: error.response?.data });
    }
});

// 7. Update Position
app.patch('/pws/updatePosition/:id', withJibbleAuth, async (req, res) => {
    try {
        const { id } = req.params;
        const { name } = req.body;
        const response = await axios.patch(`${JIBBLE_API_BASE_URL}/Positions(${id})`, { name }, {
            headers: { Authorization: `Bearer ${req.jibbleToken}`, 'Content-Type': 'application/json' }
        });
        res.json(response.data);
    } catch (error) {
        res.status(error.response ? error.response.status : 500).json({ error: 'Failed to update position', details: error.response?.data });
    }
});

// 8. Change PayPeriod Status
app.post('/pws/changePayPeriodStatus/:id', withJibbleAuth, async (req, res) => {
    try {
        const { id } = req.params;
        const response = await axios.post(`${JIBBLE_TIME_TRACKING_URL}/PayPeriods(${id})/ChangeStatus`, req.body, {
            headers: { Authorization: `Bearer ${req.jibbleToken}`, 'Content-Type': 'application/json' }
        });
        res.json(response.data);
    } catch (error) {
        res.status(error.response ? error.response.status : 500).json({ error: 'Failed to change pay period status', details: error.response?.data });
    }
});

// 9. Assign Position
app.patch('/pws/assignPosition/:memberId', withJibbleAuth, async (req, res) => {
    try {
        const { memberId } = req.params;
        const { positionId } = req.body;
        const response = await axios.patch(`${JIBBLE_API_BASE_URL}/People(${memberId})`, { positionId }, {
            headers: { Authorization: `Bearer ${req.jibbleToken}`, 'Content-Type': 'application/json' }
        });
        res.json(response.data);
    } catch (error) {
        res.status(error.response ? error.response.status : 500).json({ error: 'Failed to assign position', details: error.response?.data });
    }
});

// 10. Get Members
app.get('/pws/getMembers', withJibbleAuth, async (req, res) => {
    try {
        const response = await axios.get(`${JIBBLE_API_BASE_URL}/People`, {
            headers: { Authorization: `Bearer ${req.jibbleToken}`, Accept: 'application/json' },
            params: req.query
        });
        res.json(response.data);
    } catch (error) {
        res.status(error.response ? error.response.status : 500).json({ error: 'Failed to fetch members', details: error.response?.data });
    }
});

// 11. Create Member
app.post('/pws/createMember', withJibbleAuth, async (req, res) => {
    try {
        const response = await axios.post(`${JIBBLE_API_BASE_URL}/People`, req.body, {
            headers: { Authorization: `Bearer ${req.jibbleToken}`, 'Content-Type': 'application/json' }
        });
        res.status(201).json(response.data);
    } catch (error) {
        res.status(error.response ? error.response.status : 500).json({ error: 'Failed to create member', details: error.response?.data });
    }
});

// 12. Update Member
app.patch('/pws/updateMember/:memberId', withJibbleAuth, async (req, res) => {
    try {
        const { memberId } = req.params;
        const response = await axios.patch(`${JIBBLE_API_BASE_URL}/People(${memberId})`, req.body, {
            headers: { Authorization: `Bearer ${req.jibbleToken}`, 'Content-Type': 'application/json' }
        });
        res.json(response.data);
    } catch (error) {
        res.status(error.response ? error.response.status : 500).json({ error: 'Failed to update member', details: error.response?.data });
    }
});

// 13. Archive Member
app.patch('/pws/archiveMember/:memberId', withJibbleAuth, async (req, res) => {
    try {
        const { memberId } = req.params;
        const response = await axios.patch(`${JIBBLE_API_BASE_URL}/People(${memberId})`, { status: 'Removed' }, {
            headers: { Authorization: `Bearer ${req.jibbleToken}`, 'Content-Type': 'application/json' }
        });
        res.status(204).send();
    } catch (error) {
        res.status(error.response ? error.response.status : 500).json({ error: 'Failed to archive member', details: error.response?.data });
    }
});

// 14. Delete Member
app.delete('/pws/deleteMember/:memberId', withJibbleAuth, async (req, res) => {
    try {
        const { memberId } = req.params;
        await axios.delete(`${JIBBLE_API_BASE_URL}/People(${memberId})`, {
            headers: { Authorization: `Bearer ${req.jibbleToken}`, 'Content-Type': 'application/json' }
        });
        res.status(200).json({ message: 'Member deleted' });
    } catch (error) {
        res.status(error.response ? error.response.status : 500).json({ error: 'Failed to delete member', details: error.response?.data });
    }
});

// 15. Get Roles
app.get('/pws/getRoles', withJibbleAuth, async (req, res) => {
    try {
        const queryParams = new URLSearchParams();
        queryParams.append('$filter', "name in ('Admin','Manager','Member')");
        queryParams.append('$select', 'id,name');
        const response = await axios.get(`${JIBBLE_AUTH_API_BASE_URL}/Roles?${queryParams.toString()}`, {
            headers: { Authorization: `Bearer ${req.jibbleToken}`, 'Content-Type': 'application/json' }
        });
        res.json(response.data);
    } catch (error) {
        res.status(error.response ? error.response.status : 500).json({ error: 'Failed to fetch roles', details: error.response?.data });
    }
});

// 16. Change User Role
app.patch('/pws/changeUserRole/:userId', withJibbleAuth, async (req, res) => {
    try {
        const { userId } = req.params;
        const { roleId } = req.body;
        const body = { userRoles: [{ userId, roleId }] };
        const response = await axios.patch(`${JIBBLE_AUTH_API_BASE_URL}/Users(${userId})`, body, {
            headers: { Authorization: `Bearer ${req.jibbleToken}`, 'Content-Type': 'application/json' }
        });
        res.json(response.data);
    } catch (error) {
        res.status(error.response ? error.response.status : 500).json({ error: 'Failed to change user role', details: error.response?.data });
    }
});

// 17. Get Locations
app.get('/pws/getLocations', withJibbleAuth, async (req, res) => {
    try {
        const queryParams = new URLSearchParams(req.query);
        if (!queryParams.has('$filter')) queryParams.append('$filter', "status ne 'Archived'");
        if (!queryParams.has('$select')) queryParams.append('$select', 'id,name,code,address,geoFence,coordinates');
        const response = await axios.get(`${JIBBLE_API_BASE_URL}/Locations?${queryParams.toString()}`, {
            headers: { Authorization: `Bearer ${req.jibbleToken}`, 'Content-Type': 'application/json' }
        });
        res.json(response.data);
    } catch (error) {
        res.status(error.response ? error.response.status : 500).json({ error: 'Failed to fetch locations', details: error.response?.data });
    }
});

// 18. Create Location
app.post('/pws/createLocation', withJibbleAuth, async (req, res) => {
    try {
        const response = await axios.post(`${JIBBLE_API_BASE_URL}/Locations`, req.body, {
            headers: { Authorization: `Bearer ${req.jibbleToken}`, 'Content-Type': 'application/json' }
        });
        res.json(response.data);
    } catch (error) {
        res.status(error.response ? error.response.status : 500).json({ error: 'Failed to create location', details: error.response?.data });
    }
});

// 19. Update Location
app.patch('/pws/updateLocation/:locationId', withJibbleAuth, async (req, res) => {
    try {
        const { locationId } = req.params;
        const response = await axios.patch(`${JIBBLE_API_BASE_URL}/Locations(${locationId})`, req.body, {
            headers: { Authorization: `Bearer ${req.jibbleToken}`, 'Content-Type': 'application/json' }
        });
        res.json(response.data);
    } catch (error) {
        res.status(error.response ? error.response.status : 500).json({ error: 'Failed to update location', details: error.response?.data });
    }
});

// 20. Delete Location
app.delete('/pws/deleteLocation/:locationId', withJibbleAuth, async (req, res) => {
    try {
        const { locationId } = req.params;
        await axios.delete(`${JIBBLE_API_BASE_URL}/Locations(${locationId})`, {
            headers: { Authorization: `Bearer ${req.jibbleToken}`, 'Content-Type': 'application/json' }
        });
        res.status(204).send();
    } catch (error) {
        res.status(error.response ? error.response.status : 500).json({ error: 'Failed to delete location', details: error.response?.data });
    }
});

// 21. Get Schedules
app.get('/pws/getSchedules', withJibbleAuth, async (req, res) => {
    try {
        const queryParams = new URLSearchParams(req.query);
        const response = await axios.get(`${JIBBLE_API_BASE_URL}/Schedules?${queryParams.toString()}`, {
            headers: { Authorization: `Bearer ${req.jibbleToken}`, 'Content-Type': 'application/json' }
        });
        res.json(response.data);
    } catch (error) {
        res.status(error.response ? error.response.status : 500).json({ error: 'Failed to fetch schedules', details: error.response?.data });
    }
});

// 22. Create Schedule
app.post('/pws/createSchedule', withJibbleAuth, async (req, res) => {
    try {
        const response = await axios.post(`${JIBBLE_API_BASE_URL}/Schedules`, req.body, {
            headers: { Authorization: `Bearer ${req.jibbleToken}`, 'Content-Type': 'application/json' }
        });
        res.json(response.data);
    } catch (error) {
        res.status(error.response ? error.response.status : 500).json({ error: 'Failed to create schedule', details: error.response?.data });
    }
});

// 23. Update Schedule
app.patch('/pws/updateSchedule/:scheduleId', withJibbleAuth, async (req, res) => {
    try {
        const { scheduleId } = req.params;
        const response = await axios.patch(`${JIBBLE_API_BASE_URL}/Schedules(${scheduleId})`, req.body, {
            headers: { Authorization: `Bearer ${req.jibbleToken}`, 'Content-Type': 'application/json' }
        });
        res.json(response.data);
    } catch (error) {
        res.status(error.response ? error.response.status : 500).json({ error: 'Failed to update schedule', details: error.response?.data });
    }
});

app.listen(PORT, () => {
    console.log(`Server is running on http://localhost:${PORT}`);
});
