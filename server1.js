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
const CLIENT_URL = process.env.CLIENT_URL || 'http://localhost:3000';

// Middleware
app.use(cors());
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

// In-memory stores
const users = [
    {
        id: 'user1',
        email: 'john.doe@example.com',
        name: 'John Doe',
        password: 'password123'
    },
    {
        id: 'user2',
        email: 'jane.smith@example.com',
        name: 'Jane Smith',
        password: 'password456'
    }
];

// Clients store - managed dynamically
const clients = [];

// Store for temporary state validation
const stateStore = new Map();

// Admin credentials
const ADMIN_USERNAME = 'admin';
const ADMIN_PASSWORD = 'admin123';

// Helper function to generate secure random string
function generateSecureRandom(length = 32) {
    return crypto.randomBytes(length).toString('hex');
}

// Helper function to generate JWT
function generateJWT(user, client) {
    const now = Math.floor(Date.now() / 1000);

    const payload = {
        iss: client.client_id,
        sub: user.id,
        email: user.email,
        name: user.name,
        iat: now,
        exp: now + (60 * 60)
    };

    if (client.algorithm === 'HS256') {
        return jwt.sign(payload, client.client_secret, { algorithm: 'HS256' });
    } else {
        const signingKey = client.privateKey || globalPrivateKey;
        return jwt.sign(payload, signingKey, { algorithm: 'RS256', keyid: client.client_id });
    }
}

// Helper function to validate client
function validateClient(clientId, clientSecret) {
    const client = clients.find(c => c.client_id === clientId);
    if (!client) return null;
    if (client.client_secret !== clientSecret) return null;
    return client;
}

// Helper function to authenticate user
function authenticateUser(email, password) {
    return users.find(u => u.email === email && u.password === password);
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

app.get('/login', (req, res) => {
    const { client_id, redirect_uri, state } = req.query;

    if (!client_id || !redirect_uri) {
        return res.status(400).json({ error: 'Missing parameters' });
    }

    const client = clients.find(c => c.client_id === client_id);
    if (!client) {
        return res.status(401).json({ error: 'Invalid client_id' });
    }

    if (client.redirect_uri !== redirect_uri) {
        return res.status(400).json({ error: 'Redirect URI mismatch' });
    }
    if (!state) {
        const user = users[0]; // service / test user
        const jwtToken = generateJWT(user, client);

        const url = new URL(redirect_uri);
        url.searchParams.set('jwt_token', jwtToken);

        return res.redirect(302, url.toString());
    }
    return res.status(401).json({
        error: 'interaction_required',
        error_description: 'User interaction required'
    });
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
            privateKey: undefined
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

// GET /api/login/validate - Validate login request parameters
app.get('/api/login/validate', (req, res) => {
    const { client_id, redirect_uri, state } = req.query;

    if (!client_id || !redirect_uri) {
        return res.status(400).json({
            error: 'Missing required parameters: client_id or redirect_uri'
        });
    }

    const client = clients.find(c => c.client_id === client_id);
    if (!client) {
        return res.status(401).json({ error: 'Invalid client_id' });
    }

    if (client.redirect_uri !== redirect_uri) {
        return res.status(400).json({ error: 'Redirect URI mismatch' });
    }

    const actualState = state || `test_${generateSecureRandom(8)}`;

    stateStore.set(actualState, {
        client_id,
        redirect_uri,
        timestamp: Date.now()
    });

    for (const [key, value] of stateStore.entries()) {
        if (Date.now() - value.timestamp > 10 * 60 * 1000) {
            stateStore.delete(key);
        }
    }

    res.json({
        success: true,
        client: {
            name: client.name,
            description: client.description
        },
        state: actualState
    });
});

// POST /api/login/authenticate - Process login and issue JWT
// This endpoint now supports BOTH UI flow (returns JSON) and API flow (returns redirect)
app.post('/api/login/authenticate', (req, res) => {
    const { email, password, client_id, redirect_uri, state, response_mode } = req.body;

    if (!email || !password || !client_id || !redirect_uri) {
        return res.status(400).json({ error: 'Missing required fields' });
    }

    // Validate state if provided
    if (state) {
        const storedState = stateStore.get(state);
        if (!storedState || storedState.client_id !== client_id) {
            return res.status(400).json({ error: 'Invalid or expired state parameter' });
        }
    }

    // Authenticate user
    const user = authenticateUser(email, password);
    if (!user) {
        return res.status(401).json({ error: 'Invalid credentials' });
    }

    // Validate client
    const client = clients.find(c => c.client_id === client_id);
    if (!client) {
        return res.status(401).json({ error: 'Invalid client' });
    }

    // Validate redirect URI
    if (client.redirect_uri !== redirect_uri) {
        return res.status(400).json({ error: 'Redirect URI mismatch' });
    }

    // Generate JWT token
    const jwtToken = generateJWT(user, client);

    // Clean up state
    if (state) {
        stateStore.delete(state);
    }

    let finalUrl;

    try {
        const redirectUrl = new URL(redirect_uri);

        if (redirectUrl.searchParams.has('jwt_token')) {
            redirectUrl.searchParams.set('jwt_token', jwtToken);
        } else if (redirect_uri.includes('?jwt_token=')) {
            finalUrl = redirect_uri.replace(/jwt_token=[^&]*/, `jwt_token=${jwtToken}`);
        } else {
            redirectUrl.searchParams.set('jwt_token', jwtToken);
        }

        if (!finalUrl) {
            finalUrl = redirectUrl.toString();
        }
    } catch (error) {
        console.warn('URL parsing failed, using string replacement:', error.message);

        if (redirect_uri.includes('?jwt_token=')) {
            finalUrl = redirect_uri.replace(/jwt_token=[^&]*/, `jwt_token=${jwtToken}`);
        } else if (redirect_uri.includes('?')) {
            finalUrl = `${redirect_uri}&jwt_token=${jwtToken}`;
        } else {
            finalUrl = `${redirect_uri}?jwt_token=${jwtToken}`;
        }
    }

    console.log(`✅ Login successful for ${email}`);
    console.log(`   Original redirect: ${redirect_uri}`);
    console.log(`   Final redirect: ${finalUrl}`);

    // KEY CHANGE: Support both response modes
    // If response_mode is 'redirect', send HTTP 302 redirect (for broker/API flow)
    // Otherwise, send JSON with redirect_url (for UI flow)
    if (response_mode === 'redirect') {
        return res.redirect(302, finalUrl);
    }

    // Default: return JSON for UI flow
    res.json({
        success: true,
        redirect_url: finalUrl,
        token: jwtToken
    });
});

// ============================================================================
// PUBLIC ENDPOINTS
// ============================================================================

// GET /.well-known/jwks.json - Expose public keys for JWT verification
app.get('/.well-known/jwks.json', (req, res) => {
    const { client_id } = req.query;

    const keys = [];

    if (client_id) {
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
        login_url: `${CLIENT_URL}/login`,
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

// GET /api/users - Get demo users (for testing)
app.get('/api/users', (req, res) => {
    res.json({
        users: users.map(u => ({
            email: u.email,
            name: u.name
        }))
    });
});

app.get('*', (req, res) => {
    res.sendFile(path.join(__dirname, 'public/index.html'));
});

app.listen(PORT, () => {
    console.log(`\n🚀 JWT Identity Provider API running on port ${PORT}`);
    console.log(`\n📋 Configuration:`);
    console.log(`   - Base URL: ${BASE_URL}`);
    console.log(`   - Client URL: ${CLIENT_URL}`);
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