require('dotenv').config();
const express = require ('express');
const jwt = require('jsonwebtoken');
const sqlite3 = require('sqlite3').verbose();
const app = express();

app.use(express.json());

const cors = require("cors");
app.use(cors());

// الاتصال بقاعدة البيانات
const db = new sqlite3.Database('./database.sqlite');

db.run("CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, email TEXT, password TEXT)");
db.run("CREATE TABLE IF NOT EXISTS products (id INTEGER PRIMARY KEY, name TEXT, price REAL)");

const SECRET_KEY = process.env.ACCESS_TOKEN_SECRET || "supersecretkey";

// 1. مسار تسجيل الدخول وتوليد التوكن (Login)
app.post('/login', (req, res) => {
    const { username, password } = req.body;

    db.get("SELECT * FROM users WHERE username = ? AND password = ?", [username, password], (err, user) => {
        if (err || !user) {
            return res.status(401).json({ error: "خطأ باليوزر أو الباسورد" });
        }

        // إنشاء التوكن
        const token = jwt.sign({ id: user.id, username: user.username }, SECRET_KEY, { expiresIn: '1h' });
        res.json({ message: "Success", token });
    });
});

// 2. الميدل وير لحماية المسارات (Middleware)
const verifyToken = (req, res, next) => {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];

    if (!token) return res.status(401).json({ error: "Access Denied" });

    jwt.verify(token, SECRET_KEY, (err, user) => {
        if (err) return res.status(403).json({ error: "Invalid Token" });
        req.user = user;
        next();
    });
};

// 3. مسار محمي للتجربة (Protected Route)
app.get('/profile', verifyToken, (req, res) => {
    res.json({ message: "Welcome to your profile", user: req.user });
});

// تشغيل السيرفر
// 1. تعريف المسارات أولاً
app.get('/', (req, res) => {
    res.send('تم تشغيل السيرفر بنجاح!');
});

// إضافة مسار حفظ الأيميل و الباسوورد

app.post("/register", (req, res) => {
    const { email, password } = req.body;

    db.run(
        "INSERT INTO users (email, password) VALUES (?, ?)",
        [email, password],
        (err) => {
            if (err) return res.json({ error: "خطأ أثناء الحفظ" });
            res.json({ message: "تم حفظ المستخدم" });
        }
    );
});

// إضافة مسار حفظ المنتجات
app.post("/products", (req, res) => {
    const { name, price } = req.body;

    db.run(
        "INSERT INTO products (name, price) VALUES (?, ?)",
        [name, price],
        (err) => {
            if (err) return res.json({ error: "خطأ أثناء الحفظ" });
            res.json({ message: "تم حفظ المنتج" });
        }
    );
});

// 2. تشغيل السيرفر في النهاية
const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
    console.log(`السيرفر شغال على البورت ${PORT}`);
});



