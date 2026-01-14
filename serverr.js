const express = require('express');
const crypto = require('crypto');
const jwt = require('jsonwebtoken');
const bodyParser = require('body-parser');
const path = require('path');
const cors = require('cors');
require('dotenv').config();

const app = express();
const PORT = process.env.PORT || 3000;
const BASE_URL = process.env.BASE_URL || `http://localhost:${PORT}`;

// Middleware
app.use(cors());
app.use(bodyParser.urlencoded({ extended: true }));
app.use(bodyParser.json());
app.use(express.static('public'));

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
        iss: BASE_URL,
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
        return jwt.sign(payload, signingKey, { algorithm: 'RS256' });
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
        res.setHeader('WWW-Authenticate', 'Basic realm="Admin Area"');
        return res.status(401).json({ error: 'Authentication required' });
    }

    const base64Credentials = authHeader.split(' ')[1];
    const credentials = Buffer.from(base64Credentials, 'base64').toString('utf-8');
    const [username, password] = credentials.split(':');

    if (username === ADMIN_USERNAME && password === ADMIN_PASSWORD) {
        next();
    } else {
        res.setHeader('WWW-Authenticate', 'Basic realm="Admin Area"');
        return res.status(401).json({ error: 'Invalid credentials' });
    }
}

// ============================================================================
// API ROUTES
// ============================================================================

// GET /api/stats - Get system statistics
app.get('/api/stats', (req, res) => {
    res.json({
        clients: clients.length,
        users: users.length,
        baseUrl: BASE_URL
    });
});

// GET /api/clients - List all clients (requires auth)
app.get('/api/clients', checkAdminAuth, (req, res) => {
    res.json({
        clients: clients.map(c => ({
            ...c,
            privateKey: c.algorithm === 'RS256' ? '[HIDDEN]' : undefined
        })),
        total: clients.length
    });
});

// POST /api/clients - Create new client (requires auth)
app.post('/api/clients', checkAdminAuth, (req, res) => {
    const { client_name, redirect_uri, description, algorithm } = req.body;

    if (!client_name || !redirect_uri) {
        return res.status(400).json({ error: 'client_name and redirect_uri are required' });
    }

    const newClient = {
        client_id: `${generateSecureRandom(9)}`,
        client_secret: generateSecureRandom(12),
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
        client: {
            ...newClient,
            privateKey: undefined
        },
        login_url: `${BASE_URL}/login`
    });
});

// DELETE /api/clients/:clientId - Delete client (requires auth)
app.delete('/api/clients/:clientId', checkAdminAuth, (req, res) => {
    const { clientId } = req.params;
    const index = clients.findIndex(c => c.client_id === clientId);

    if (index === -1) {
        return res.status(404).json({ error: 'Client not found' });
    }

    clients.splice(index, 1);
    res.json({ success: true, message: 'Client deleted successfully' });
});

// POST /api/auth/login - Authenticate user and issue JWT
app.post('/api/auth/login', (req, res) => {
    const { email, password, client_id, redirect_uri, state } = req.body;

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

    // Build redirect URL
    const redirectUrl = new URL(redirect_uri);
    redirectUrl.searchParams.set('id_token', jwtToken);
    if (state) {
        redirectUrl.searchParams.set('state', state);
    }

    console.log(`✅ Login successful for ${email}`);

    res.json({
        success: true,
        redirect_url: redirectUrl.toString(),
        token: jwtToken
    });
});

// GET /api/client-info - Get client information for login
app.get('/api/client-info', (req, res) => {
    const { client_id, redirect_uri, state } = req.query;

    if (!client_id || !redirect_uri) {
        return res.status(400).json({ error: 'Missing required parameters' });
    }

    const client = clients.find(c => c.client_id === client_id);
    if (!client) {
        return res.status(404).json({ error: 'Invalid client_id' });
    }

    if (client.redirect_uri !== redirect_uri) {
        return res.status(400).json({ error: 'Redirect URI mismatch' });
    }

    // Generate state if not provided
    const actualState = state || `test_${generateSecureRandom(8)}`;

    // Store state temporarily
    stateStore.set(actualState, { 
        client_id, 
        redirect_uri, 
        timestamp: Date.now() 
    });

    // Clean up old states
    for (const [key, value] of stateStore.entries()) {
        if (Date.now() - value.timestamp > 10 * 60 * 1000) {
            stateStore.delete(key);
        }
    }

    res.json({
        client: {
            id: client.client_id,
            name: client.name,
            description: client.description
        },
        state: actualState
    });
});

// GET /.well-known/jwks.json - Expose public keys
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

// GET /api/metadata/:client_id - IDP metadata
app.get('/api/metadata/:client_id', (req, res) => {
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
        token_endpoint: `${BASE_URL}/api/auth/login`,
        user_identifier_claim: 'email',
        supported_claims: ['sub', 'email', 'name', 'iat', 'exp'],
        x509_certificate: client.algorithm === 'RS256' ? client.x509Certificate : null,
        verification_method: client.algorithm === 'HS256'
            ? 'Use Client Secret for HMAC verification'
            : 'Use X.509 Certificate for RSA verification'
    });
});

// GET /health - Health check
app.get('/health', (req, res) => {
    res.json({
        status: 'healthy',
        timestamp: new Date().toISOString(),
        base_url: BASE_URL,
        clients: clients.length,
        users: users.length
    });
});

// Serve static HTML files
app.get('/', (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

app.get('/admin', (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'admin.html'));
});

app.get('/login', (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'login.html'));
});

app.listen(PORT, () => {
    console.log(`\n🚀 JWT Identity Provider running on port ${PORT}`);
    console.log(`\n📋 Configuration:`);
    console.log(`   - Base URL: ${BASE_URL}`);
    console.log(`\n📋 Available endpoints:`);
    console.log(`   - ${BASE_URL}/`);
    console.log(`   - ${BASE_URL}/admin (admin/admin123)`);
    console.log(`   - ${BASE_URL}/login`);
    console.log(`   - ${BASE_URL}/api/*`);
    console.log(`\n👥 Demo users:`);
    users.forEach(user => {
        console.log(`   - ${user.email} / ${user.password}`);
    });
    console.log(`\n✅ Ready to receive requests!\n`);
});