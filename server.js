require('dotenv').config();
const express = require('express');
const mysql = require('mysql2');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const bodyParser = require('body-parser');
const cors = require('cors');
const path = require('path');

const app = express();

app.use(bodyParser.json());
app.use(cors());
app.use(express.static(path.join(__dirname, 'public')));

// Use environment variables for config
const JWT_SECRET = process.env.JWT_SECRET || 'your_jwt_secret';

const dbConfig = {
  host: process.env.DB_HOST || 'localhost',
  user: process.env.DB_USER || 'root',
  password: process.env.DB_PASS || '0000',
  database: process.env.DB_NAME || 'company_management',
};

const db = mysql.createConnection(dbConfig);

db.connect(err => {
  if (err) {
    console.error('MySQL connection failed:', err);
    process.exit(1);
  }
  console.log('MySQL Connected');
});

// Authentication middleware
const authenticateToken = (req, res, next) => {
  const authHeader = req.headers['authorization'];
  if (!authHeader) return res.sendStatus(401);
  const token = authHeader.split(' ')[1];
  if (!token) return res.sendStatus(401);

  jwt.verify(token, JWT_SECRET, (err, user) => {
    if (err) return res.sendStatus(403);
    req.user = user;
    next();
  });
};

// Role authorization middleware
const authorizeRoles = (...roles) => {
  return (req, res, next) => {
    if (!roles.includes(req.user.role)) {
      return res.status(403).json({ message: 'Access denied' });
    }
    next();
  };
};

// USER registration & login
app.post('/api/register', async (req, res) => {
  const { name, email, password, role } = req.body;
  if (!name || !email || !password)
    return res.status(400).json({ message: 'Missing required fields' });
  try {
    const hashedPassword = await bcrypt.hash(password, 10);
    const sql = 'INSERT INTO users (name, email, password, role) VALUES (?, ?, ?, ?)';
    db.query(sql, [name, email, hashedPassword, role || 'employee'], (err, result) => {
      if (err) {
        if (err.code === 'ER_DUP_ENTRY')
          return res.status(400).json({ message: 'Email already registered' });
        return res.status(500).json({ error: err });
      }
      res.json({ message: 'User registered successfully', userId: result.insertId });
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/login', (req, res) => {
  const { email, password } = req.body;
  if (!email || !password)
    return res.status(400).json({ message: 'Missing email or password' });
  const sql = 'SELECT * FROM users WHERE email = ?';
  db.query(sql, [email], async (err, results) => {
    if (err) return res.status(500).json({ error: err });
    if (results.length === 0)
      return res.status(400).json({ message: 'User not found' });
    const user = results[0];
    const valid = await bcrypt.compare(password, user.password);
    if (!valid) return res.status(400).json({ message: 'Invalid password' });
    const token = jwt.sign(
      { id: user.id, role: user.role, name: user.name },
      JWT_SECRET,
      { expiresIn: '8h' }
    );
    res.json({ token, user: { id: user.id, name: user.name, role: user.role } });
  });
});

// USERS for payroll dropdowns
app.get('/api/users', authenticateToken, authorizeRoles('admin', 'manager'), (req, res) => {
  db.query('SELECT id, name FROM users', (err, results) => {
    if (err) return res.status(500).json({ error: err });
    res.json(results);
  });
});

// EXPENSES CRUD
app.post('/api/expenses', authenticateToken, (req, res) => {
  const { amount, expense_type, description, expense_date } = req.body;
  if (!amount || !expense_type || !expense_date)
    return res.status(400).json({ message: 'Missing required fields' });
  const sql =
    'INSERT INTO expenses (amount, expense_type, description, expense_date, user_id) VALUES (?, ?, ?, ?, ?)';
  db.query(sql, [amount, expense_type, description || '', expense_date, req.user.id], (err, result) => {
    if (err) return res.status(500).json({ error: err });
    res.json({ message: 'Expense added', expenseId: result.insertId });
  });
});
app.get('/api/expenses', authenticateToken, authorizeRoles('admin', 'manager'), (req, res) => {
  const sql =
    'SELECT e.*, u.name as user_name FROM expenses e LEFT JOIN users u ON e.user_id = u.id ORDER BY expense_date DESC';
  db.query(sql, (err, results) => {
    if (err) return res.status(500).json({ error: err });
    res.json(results);
  });
});

// ORDERS CRUD
app.post('/api/orders', authenticateToken, (req, res) => {
  const { product_name, quantity_ordered, quantity_delivered, order_date } = req.body;
  if (!product_name || !quantity_ordered || !order_date)
    return res.status(400).json({ message: 'Missing required fields' });
  const sql =
    'INSERT INTO orders (product_name, quantity_ordered, quantity_delivered, order_date, user_id) VALUES (?, ?, ?, ?, ?)';
  db.query(
    sql,
    [product_name, quantity_ordered, quantity_delivered || 0, order_date, req.user.id],
    (err, result) => {
      if (err) return res.status(500).json({ error: err });
      res.json({ message: 'Order added', orderId: result.insertId });
    }
  );
});
app.get('/api/orders', authenticateToken, authorizeRoles('admin', 'manager'), (req, res) => {
  const sql =
    'SELECT o.*, u.name as user_name FROM orders o LEFT JOIN users u ON o.user_id = u.id ORDER BY order_date DESC';
  db.query(sql, (err, results) => {
    if (err) return res.status(500).json({ error: err });
    res.json(results);
  });
});

// PRODUCTION CRUD
app.post('/api/production', authenticateToken, (req, res) => {
  const { product_name, quantity_produced, production_date } = req.body;
  if (!product_name || !quantity_produced || !production_date)
    return res.status(400).json({ message: 'Missing required fields' });
  const sql =
    'INSERT INTO production (product_name, quantity_produced, production_date, user_id) VALUES (?, ?, ?, ?)';
  db.query(sql, [product_name, quantity_produced, production_date, req.user.id], (err, result) => {
    if (err) return res.status(500).json({ error: err });
    res.json({ message: 'Production record added', productionId: result.insertId });
  });
});
app.get('/api/production', authenticateToken, authorizeRoles('admin', 'manager'), (req, res) => {
  const sql =
    'SELECT p.*, u.name as user_name FROM production p LEFT JOIN users u ON p.user_id = u.id ORDER BY production_date DESC';
  db.query(sql, (err, results) => {
    if (err) return res.status(500).json({ error: err });
    res.json(results);
  });
});

// WORKERS (for Attendance)
app.get('/api/workers', authenticateToken, authorizeRoles('admin', 'manager'), (req, res) => {
  db.query('SELECT * FROM workers', (err, results) => {
    if (err) return res.status(500).json({ error: err });
    res.json(results);
  });
});
app.post('/api/workers', authenticateToken, authorizeRoles('admin', 'manager'), (req, res) => {
  const { worker_name } = req.body;
  if (!worker_name) return res.status(400).json({ message: 'Worker name required' });
  db.query('INSERT INTO workers (worker_name) VALUES (?)', [worker_name], (err, result) => {
    if (err) return res.status(500).json({ error: err });
    res.json({ message: 'Worker added', workerId: result.insertId });
  });
});

// ATTENDANCE CRUD
app.post('/api/attendance', authenticateToken, authorizeRoles('admin', 'manager'), (req, res) => {
  const { worker_id, status, attendance_date } = req.body;
  if (!worker_id || !status || !attendance_date)
    return res.status(400).json({ message: 'Missing required fields' });

  // Upsert attendance record to avoid duplicates for same day and worker
  db.query(
    'SELECT * FROM attendance WHERE worker_id = ? AND attendance_date = ?',
    [worker_id, attendance_date],
    (err, results) => {
      if (err) return res.status(500).json({ error: err });
      if (results.length > 0) {
        db.query('UPDATE attendance SET status = ? WHERE id = ?', [status, results[0].id], (err) => {
          if (err) return res.status(500).json({ error: err });
          res.json({ message: 'Attendance updated' });
        });
      } else {
        db.query(
          'INSERT INTO attendance (worker_id, status, attendance_date) VALUES (?, ?, ?)',
          [worker_id, status, attendance_date],
          (err) => {
            if (err) return res.status(500).json({ error: err });
            res.json({ message: 'Attendance recorded' });
          }
        );
      }
    }
  );
});
app.get('/api/attendance', authenticateToken, authorizeRoles('admin', 'manager'), (req, res) => {
  const sql = `
    SELECT a.id, w.worker_name, a.status, a.attendance_date
    FROM attendance a
    LEFT JOIN workers w ON a.worker_id = w.id
    ORDER BY a.attendance_date DESC`;
  db.query(sql, (err, results) => {
    if (err) return res.status(500).json({ error: err });
    res.json(results);
  });
});

// SALARY / PAYROLL
app.post('/api/salaries', authenticateToken, authorizeRoles('admin'), (req, res) => {
  const { user_id, base_salary, effective_from, effective_to } = req.body;
  if (!user_id || !base_salary || !effective_from)
    return res.status(400).json({ message: 'Missing required fields' });
  const sql = 'INSERT INTO salaries (user_id, base_salary, effective_from, effective_to) VALUES (?, ?, ?, ?)';
  db.query(sql, [user_id, base_salary, effective_from, effective_to || null], (err, result) => {
    if (err) return res.status(500).json({ error: err });
    res.json({ message: 'Salary record added', salaryId: result.insertId });
  });
});
app.get('/api/salaries/:user_id', authenticateToken, (req, res) => {
  const requestedUserId = req.params.user_id;
  if (req.user.role !== 'admin' && req.user.id != requestedUserId) {
    return res.status(403).json({ message: 'Access denied' });
  }
  const sql = 'SELECT * FROM salaries WHERE user_id = ? ORDER BY effective_from DESC';
  db.query(sql, [requestedUserId], (err, results) => {
    if (err) return res.status(500).json({ error: err });
    res.json(results);
  });
});

// DEDUCTION
app.post('/api/deductions', authenticateToken, authorizeRoles('admin'), (req, res) => {
  const { user_id, amount, reason, deduction_date } = req.body;
  if (!user_id || !amount || !reason || !deduction_date) {
    return res.status(400).json({ message: 'Missing required fields' });
  }
  const sql = 'INSERT INTO deductions (user_id, amount, reason, deduction_date) VALUES (?, ?, ?, ?)';
  db.query(sql, [user_id, amount, reason, deduction_date], (err, result) => {
    if (err) return res.status(500).json({ error: err });
    res.json({ message: 'Deduction added', deductionId: result.insertId });
  });
});
app.get('/api/deductions/:user_id', authenticateToken, (req, res) => {
  const requestedUserId = req.params.user_id;
  if (req.user.role !== 'admin' && req.user.id != requestedUserId) {
    return res.status(403).json({ message: 'Access denied' });
  }
  const sql = 'SELECT * FROM deductions WHERE user_id = ? ORDER BY deduction_date DESC';
  db.query(sql, [requestedUserId], (err, results) => {
    if (err) return res.status(500).json({ error: err });
    res.json(results);
  });
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
});
