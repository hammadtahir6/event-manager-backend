require('dotenv').config();
const express = require('express');
const mysql = require('mysql2');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');

const app = express();

// Configure CORS to allow requests from your frontend
app.use(cors({
    origin: '*', // Allow all origins for simplicity in this demo. In production, specify your frontend URL.
    methods: ['GET', 'POST', 'PUT', 'DELETE'],
    allowedHeaders: ['Content-Type', 'Authorization']
}));

app.use(express.json());

// Database Connection Configuration
const dbConfig = {
    host: process.env.DB_HOST || 'localhost',
    user: process.env.DB_USER || 'root',
    password: process.env.DB_PASSWORD || '',
    database: process.env.DB_NAME || 'event_manager_db',
    port: process.env.DB_PORT || 3306,
    // Add SSL for cloud databases (like Aiven/Render) if not on localhost
    ...(process.env.DB_HOST !== 'localhost' && {
        ssl: {
            rejectUnauthorized: false
        }
    })
};

const db = mysql.createPool(dbConfig);

// Test DB Connection
db.getConnection((err, connection) => {
    if (err) {
        console.error('❌ Error connecting to MySQL:', err.message);
    } else {
        console.log('✅ Connected to MySQL database');
        connection.release();
    }
});

// --- Routes ---

// Health Check (To verify server is running)
app.get('/', (req, res) => {
    res.send('Event Manager API is running!');
});

// Register
app.post('/api/signup', async (req, res) => {
    const { name, email, password, role, country } = req.body;
    
    if (!email || !password || !name) {
        return res.status(400).json({ error: 'Name, email, and password are required' });
    }

    // Check if user exists
    const checkUser = 'SELECT * FROM users WHERE email = ?';
    db.query(checkUser, [email], async (err, results) => {
        if (err) {
            console.error(err);
            return res.status(500).json({ error: 'Database error checking user' });
        }
        if (results.length > 0) return res.status(400).json({ error: 'User already exists' });

        // Hash password
        try {
            const hashedPassword = await bcrypt.hash(password, 10);

            // Insert User
            const sql = 'INSERT INTO users (name, email, password_hash, role, country) VALUES (?, ?, ?, ?, ?)';
            db.query(sql, [name, email, hashedPassword, role, country], (err, result) => {
                if (err) {
                    console.error(err);
                    return res.status(500).json({ error: 'Error creating user' });
                }
                res.status(201).json({ message: 'User registered successfully' });
            });
        } catch (hashError) {
            res.status(500).json({ error: 'Error hashing password' });
        }
    });
});

// Login
app.post('/api/login', (req, res) => {
    const { email, password } = req.body;
    
    const sql = 'SELECT * FROM users WHERE email = ?';
    db.query(sql, [email], async (err, results) => {
        if (err) {
            console.error(err);
            return res.status(500).json({ error: 'Database error during login' });
        }
        if (results.length === 0) return res.status(400).json({ error: 'User not found' });

        const user = results[0];
        const isMatch = await bcrypt.compare(password, user.password_hash);
        
        if (!isMatch) return res.status(400).json({ error: 'Invalid password' });

        // Create Token
        const token = jwt.sign(
            { id: user.id, role: user.role }, 
            process.env.JWT_SECRET || 'secretkey', 
            { expiresIn: '1h' }
        );
        
        res.json({ 
            token, 
            user: { 
                id: user.id, 
                name: user.name, 
                email: user.email,
                role: user.role, 
                country: user.country 
            } 
        });
    });
});

// Start Server
const PORT = process.env.PORT || 5000;
app.listen(PORT, () => {
    console.log(`🚀 Backend running on port ${PORT}`);
});