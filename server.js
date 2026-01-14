const express = require('express');
const crypto = require('crypto');
const jwt = require('jsonwebtoken');
const bodyParser = require('body-parser');
const cors = require('cors');
require('dotenv').config();
const path = require('path');

const app = express();
const PORT = process.env.PORT || 3001;
const BASE_URL = process.env.BASE_URL || `http://localhost:${PORT}`;
const fs = require('fs');
const yaml = require('js-yaml');

const USERS_FILE = path.join(__dirname, 'server/data/users.yaml');

function loadUsers() {
    if (!fs.existsSync(USERS_FILE)) {
        fs.writeFileSync(USERS_FILE, yaml.dump({ users: [] }));
    }
    const file = fs.readFileSync(USERS_FILE, 'utf8');
    return yaml.load(file).users || [];
}

function saveUsers(users) {
    fs.writeFileSync(USERS_FILE, yaml.dump({ users }));
}

app.use(bodyParser.urlencoded({ extended: true }));
app.use(bodyParser.json());
app.use(express.static(path.join(__dirname, '../client/build')));

// Generate RSA key pair for JWT signing (global fallback)
const { privateKey: globalPrivateKey, publicKey: globalPublicKey } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: {
        type: 'spki',
        format: 'pem'
    },
    privateKeyEncoding: {
        type: 'pkcs8',
        format: 'pem'
    }
});

// Clients store - managed dynamically
const clients = [];

const users = loadUsers();

// Store for temporary state validation
const stateStore = new Map();

// Admin credentials
const ADMIN_USERNAME = 'admin';
const ADMIN_PASSWORD = 'admin123';

// Helper function to generate secure random string
function generateSecureRandom(length = 32) {
    return crypto.randomBytes(length).toString('hex');
}

// Helper function to generate JWT - CRITICAL: Must match miniOrange expectations
function generateJWT(user, client) {
    const now = Math.floor(Date.now() / 1000);

    // CRITICAL: Payload must include all required claims according to miniOrange
    const payload = {
        iss: client.client_id,              // Issuer - must match IDP Entity ID in miniOrange
        sub: user.id,               // Subject - user identifier
        email: user.email,          // Email attribute
        name: user.name,            // Name attribute
        iat: now,                   // Issued at - required for timestamp validation
        exp: now + (60 * 60)        // Expiration - 1 hour from now
    };

    // Sign with appropriate algorithm
    if (client.algorithm === 'HS256') {
        return jwt.sign(payload, client.client_secret, { algorithm: 'HS256' });
    } else {
        // Use client-specific key or fallback to global
        const signingKey = client.privateKey || globalPrivateKey;
        return jwt.sign(payload, signingKey, { algorithm: 'RS256', keyid: client.client_id });
    }
}

function requireAuth(req, res, next) {
    const openPaths = [
            '/login',

        '/api/admin/login',
        '/api/login/authenticate',
        '/api/login/validate',
        '/.well-known/jwks.json',
        '/api/health'
    ];

    if (openPaths.includes(req.path)) {
        return next();
    }

    checkAdminAuth(req, res, next);
}

function authenticateUser(email, password) {
    const users = loadUsers();
    return users.find(
        u => u.email === email && u.password === password
    );
}


// Helper function to check admin auth
function checkAdminAuth(req, res, next) {
    const authHeader = req.headers.authorization;

    if (!authHeader || !authHeader.startsWith('Basic ')) {
        return res.status(401).json({ error: 'Authentication required' });
    }

    const base64Credentials = authHeader.split(' ')[1];
    const credentials = Buffer.from(base64Credentials, 'base64').toString('utf-8');
    const [username, password] = credentials.split(':');

    if (username === ADMIN_USERNAME && password === ADMIN_PASSWORD) {
        next();
    } else {
        return res.status(401).json({ error: 'Invalid credentials' });
    }
}

//middleware 

app.use(requireAuth);

// ============================================================================
// ADMIN API ROUTES
// ============================================================================

// POST /api/admin/users
app.post('/api/admin/users', checkAdminAuth, (req, res) => {
    const { email, name, password, username } = req.body;

    if (!email || !name || !password) {
        return res.status(400).json({ error: 'email, name, password required' });
    }

    const users = loadUsers();

    if (users.find(u => u.email === email)) {
        return res.status(409).json({ error: 'User already exists' });
    }

    const newUser = {
        id: crypto.randomUUID(),
        email,
        name,
        password,
        username
    };

    users.push(newUser);
    saveUsers(users);

    res.status(201).json({
        success: true,
        user: {
            id: newUser.id,
            email: newUser.email,
            name: newUser.name,
            username: newUser.username
        }
    });
});

// DELETE /api/admin/users/:email
app.delete('/api/admin/users/:email', checkAdminAuth, (req, res) => {
    const { email } = req.params;
    const users = loadUsers();

    const index = users.findIndex(u => u.email === email);
    if (index === -1) {
        return res.status(404).json({ error: 'User not found' });
    }

    users.splice(index, 1);
    saveUsers(users);

    res.json({ success: true, message: 'User deleted' });
});


app.post('/api/admin/login', (req, res) => {
    const { username, password } = req.body;

    if (username === ADMIN_USERNAME && password === ADMIN_PASSWORD) {
        const token = Buffer.from(`${username}:${password}`).toString('base64');
        res.json({
            success: true,
            token,
            username
        });
    } else {
        res.status(401).json({ error: 'Invalid credentials' });
    }
});

app.get('/login', (req, res) => {
    const { client_id, redirect_uri, state } = req.query;

    if (!client_id || !redirect_uri) {
        return res.status(400).json({ error: 'client_id and redirect_uri required' });
    }

    // Validate client
    const client = clients.find(c => c.client_id === client_id);
    if (!client) {
        return res.status(401).json({ error: 'Invalid client_id' });
    }

    if (client.redirect_uri !== redirect_uri) {
        return res.status(400).json({ error: 'Redirect URI mismatch' });
    }

    // Backend-only: auto-login user OR redirect to your auth API
    return res.redirect(
        `/api/login/validate?client_id=${client_id}&redirect_uri=${encodeURIComponent(redirect_uri)}${state ? `&state=${state}` : ''}`
    );
});

// GET /api/admin/stats - Get system statistics
app.get('/api/admin/stats', checkAdminAuth, (req, res) => {
    res.json({
        clients: clients.length,
        users: users.length,
        status: 'healthy',
        baseUrl: BASE_URL
    });
});

// GET /api/admin/clients - List all clients
app.get('/api/admin/clients', checkAdminAuth, (req, res) => {
    res.json({
        clients: clients.map(c => ({
            ...c,
            privateKey: undefined // Don't expose private keys in list
        })),
        total: clients.length
    });
});

// POST /api/admin/clients - Create new client
app.post('/api/admin/clients', checkAdminAuth, (req, res) => {
    const { client_name, redirect_uri, description, algorithm } = req.body;

    if (!client_name || !redirect_uri) {
        return res.status(400).json({ error: 'client_name and redirect_uri are required' });
    }

    const newClient = {
        client_id: `${generateSecureRandom(8)}`,
        client_secret: generateSecureRandom(10),
        algorithm: algorithm || 'RS256',
        name: client_name,
        redirect_uri: redirect_uri,
        description: description || '',
        created_at: new Date().toISOString()
    };

    if (newClient.algorithm === 'RS256') {
        const { privateKey: clientPrivateKey, publicKey: clientPublicKey } = crypto.generateKeyPairSync('rsa', {
            modulusLength: 2048,
            publicKeyEncoding: { type: 'spki', format: 'pem' },
            privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
        });

        newClient.privateKey = clientPrivateKey;
        newClient.publicKey = clientPublicKey;

        // Generate X.509 certificate format for miniOrange
        newClient.x509Certificate = clientPublicKey
            .replace('-----BEGIN PUBLIC KEY-----', '')
            .replace('-----END PUBLIC KEY-----', '')
            .replace(/\n/g, '');
    }

    clients.push(newClient);

    res.status(201).json({
        success: true,
        client: newClient,
        login_url: `${BASE_URL}/login?client_id=${newClient.client_id}&redirect_uri=${encodeURIComponent(newClient.redirect_uri)}`
    });
});

// DELETE /api/admin/clients/:clientId - Delete client
app.delete('/api/admin/clients/:clientId', checkAdminAuth, (req, res) => {
    const { clientId } = req.params;
    const index = clients.findIndex(c => c.client_id === clientId);

    if (index === -1) {
        return res.status(404).json({ error: 'Client not found' });
    }

    clients.splice(index, 1);
    res.json({ success: true, message: 'Client deleted successfully' });
});

// ============================================================================
// JWT LOGIN FLOW API ROUTES
// ============================================================================



// GET /api/login/validate
app.get('/api/login/validate', (req, res) => {
    const { client_id, redirect_uri, state } = req.query;

    if (!client_id || !redirect_uri) {
        return res.status(400).send('Missing parameters');
    }

    const client = clients.find(c => c.client_id === client_id);
    if (!client || client.redirect_uri !== redirect_uri) {
        return res.status(400).send('Invalid client');
    }

    const actualState = state || `broker_${generateSecureRandom(8)}`;

    stateStore.set(actualState, {
        client_id,
        redirect_uri,
        timestamp: Date.now()
    });

    // 🔑 DO NOT respond JSON
    // 🔑 Hand control BACK to miniOrange broker
    return res.redirect(
        `${redirect_uri}?state=${encodeURIComponent(actualState)}`
    );
});


app.get('/api/login/authenticate', (req, res) => {
    const { client_id, redirect_uri, state, email } = req.query;

    if (!client_id || !redirect_uri || !state) {
        return res.status(400).json({ error: 'Missing parameters' });
    }

    const storedState = stateStore.get(state);
    if (!storedState || storedState.client_id !== client_id) {
        return res.status(400).json({ error: 'Invalid or expired state' });
    }

    const client = clients.find(c => c.client_id === client_id);
    if (!client || client.redirect_uri !== redirect_uri) {
        return res.status(400).json({ error: 'Client validation failed' });
    }

    // 🔁 miniOrange has NOT authenticated yet
    if (!email) {
        return res.redirect(redirect_uri);
    }

    const user = users.find(u => u.email === email);
    if (!user) {
        return res.status(401).json({ error: 'User not found' });
    }

    const jwtToken = generateJWT(user, client);
    stateStore.delete(state);

    const finalRedirect =
        `${redirect_uri}?jwt_token=${encodeURIComponent(jwtToken)}` +
        `&state=${encodeURIComponent(state)}`;

    return res.redirect(finalRedirect);
});


// ============================================================================
// PUBLIC ENDPOINTS
// ============================================================================

// GET /.well-known/jwks.json - Expose public keys for JWT verification
app.get('/.well-known/jwks.json', (req, res) => {
    const { client_id } = req.query;

    const keys = [];

    if (client_id) {
        // Return specific client's key
        const client = clients.find(c => c.client_id === client_id);
        if (client && client.algorithm === 'RS256' && client.publicKey) {
            const publicKeyObject = crypto.createPublicKey(client.publicKey);
            const jwk = publicKeyObject.export({ format: 'jwk' });
            jwk.kid = client.client_id;
            jwk.alg = 'RS256';
            jwk.use = 'sig';
            keys.push(jwk);
        }
    } else {
        // Return all RS256 client keys
        clients.forEach(client => {
            if (client.algorithm === 'RS256' && client.publicKey) {
                const publicKeyObject = crypto.createPublicKey(client.publicKey);
                const jwk = publicKeyObject.export({ format: 'jwk' });
                jwk.kid = client.client_id;
                jwk.alg = 'RS256';
                jwk.use = 'sig';
                keys.push(jwk);
            }
        });
    }

    res.json({ keys });
});

// GET /api/idp/metadata/:client_id - IDP metadata for miniOrange configuration
app.get('/api/idp/metadata/:client_id', (req, res) => {
    const { client_id } = req.params;
    const client = clients.find(c => c.client_id === client_id);

    if (!client) {
        return res.status(404).json({ error: 'Client not found' });
    }

    res.json({
        issuer: BASE_URL,
        client_id: client.client_id,
        client_secret: client.client_secret,
        algorithm: client.algorithm,
        login_url: `${BASE_URL}/login`,
        jwks_uri: client.algorithm === 'RS256'
            ? `${BASE_URL}/.well-known/jwks.json?client_id=${client_id}`
            : null,
        token_endpoint: `${BASE_URL}/api/login/authenticate`,
        user_identifier_claim: 'email',
        supported_claims: ['sub', 'email', 'name', 'iat', 'exp'],
        x509_certificate: client.algorithm === 'RS256' ? client.x509Certificate : null,
        verification_method: client.algorithm === 'HS256'
            ? 'Use Client Secret for HMAC verification'
            : 'Use X.509 Certificate for RSA verification'
    });
});

// GET /api/health - Health check endpoint
app.get('/api/health', (req, res) => {
    res.json({
        status: 'healthy',
        timestamp: new Date().toISOString(),
        base_url: BASE_URL,
        clients: clients.length,
        users: users.length
    });
});

app.get('/api/users', checkAdminAuth, (req, res) => {
    const users = loadUsers();
    res.json({
        users: users.map(u => ({
            email: u.email,
            name: u.name
        }))
    });
});


// app.get('*', (req, res) => {
//     res.sendFile(path.join(__dirname, '../client/build/index.html'));
// });

app.listen(PORT, () => {
    console.log(`\n🚀 JWT Identity Provider API running on port ${PORT}`);
    console.log(`\n📋 Configuration:`);
    console.log(`   - Base URL: ${BASE_URL}`);
    console.log(`   - Client URL: ${BASE_URL}`);
    console.log(`\n📋 Available API endpoints:`);
    console.log(`   - POST ${BASE_URL}/api/admin/login`);
    console.log(`   - GET  ${BASE_URL}/api/admin/stats`);
    console.log(`   - GET  ${BASE_URL}/api/admin/clients`);
    console.log(`   - POST ${BASE_URL}/api/admin/clients`);
    console.log(`   - GET  ${BASE_URL}/api/login/validate`);
    console.log(`   - POST ${BASE_URL}/api/login/authenticate`);
    console.log(`   - GET  ${BASE_URL}/.well-known/jwks.json`);
    console.log(`\n👥 Demo users:`);
    users.forEach(user => {
        console.log(`   - ${user.email} / ${user.password}`);
    });
    console.log(`\n✅ Ready to receive requests!\n`);
});