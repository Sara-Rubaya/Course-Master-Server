// index.js
require('dotenv').config();
const express = require('express');
const mongoose = require('mongoose');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { randomKey } = require('./keyConvert');

const app = express();
app.use(cors());
app.use(express.json({ limit: '5mb' }));

// env
const PORT = process.env.PORT || 5000;
const MONGO_URL = process.env.MONGO_URL || process.env.MONGODB_URI;
const JWT_SECRET = process.env.JWT_SECRET || randomKey(32);
const STRIPE_SECRET = process.env.STRIPE_SECRET || null;

// connect mongo
if (!MONGO_URL) {
  console.error('MONGO_URL is not set in .env');
  process.exit(1);
}
mongoose.set('strictQuery', false);
mongoose.connect(MONGO_URL)
  .then(() => console.log('MongoDB connected'))
  .catch(err => {
    console.error('MongoDB connection error:', err);
    process.exit(1);
  });

// === Models ===
const { Schema } = mongoose;

const userSchema = new Schema({
  name: { type: String },
  email: { type: String, required: true, unique: true, lowercase: true },
  passwordHash: { type: String, required: true },
  role: { type: String, enum: ['student', 'admin', 'instructor'], default: 'student' },
  photoURL: { type: String }
}, { timestamps: true });

const courseSchema = new Schema({
  title: { type: String, required: true },
  description: { type: String },
  price: { type: Number, default: 0 },
  seats: { type: Number, default: 0 },
  instructor: { type: Schema.Types.ObjectId, ref: 'User', required: true },
  category: { type: String },
  image: { type: String },
  createdAt: { type: Date, default: Date.now },
  status: { type: String, enum: ['pending', 'approved', 'rejected'], default: 'pending' },
  enrolledCount: { type: Number, default: 0 }
});

const enrollmentSchema = new Schema({
  student: { type: Schema.Types.ObjectId, ref: 'User', required: true },
  course: { type: Schema.Types.ObjectId, ref: 'Course', required: true },
  pricePaid: { type: Number, default: 0 },
  paid: { type: Boolean, default: false },
  createdAt: { type: Date, default: Date.now }
});

const User = mongoose.model('User', userSchema);
const Course = mongoose.model('Course', courseSchema);
const Enrollment = mongoose.model('Enrollment', enrollmentSchema);

// === Helpers & Middlewares ===
function generateToken(user) {
  return jwt.sign(
    { userId: user._id.toString(), email: user.email, role: user.role },
    JWT_SECRET,
    { expiresIn: '7d' }
  );
}

function authMiddleware(req, res, next) {
  const auth = req.headers.authorization;
  if (!auth || !auth.startsWith('Bearer ')) {
    return res.status(401).json({ message: 'Unauthorized' });
  }
  const token = auth.split(' ')[1];
  try {
    const payload = jwt.verify(token, JWT_SECRET);
    req.user = payload;
    next();
  } catch (err) {
    return res.status(401).json({ message: 'Invalid token' });
  }
}

function requireRole(...roles) {
  return (req, res, next) => {
    if (!req.user) return res.status(401).json({ message: 'Unauthorized' });
    if (!roles.includes(req.user.role)) return res.status(403).json({ message: 'Forbidden' });
    next();
  };
}

// === Routes ===

// Health
app.get('/api/health', (req, res) => res.json({ ok: true, time: new Date().toISOString() }));

// ----- Auth: register / login -----
app.post('/api/auth/register', async (req, res) => {
  try {
    const { name, email, password, role, photoURL } = req.body;
    if (!email || !password) return res.status(400).json({ message: 'email and password required' });

    const existing = await User.findOne({ email: email.toLowerCase() });
    if (existing) return res.status(409).json({ message: 'User already exists' });

    const salt = await bcrypt.genSalt(10);
    const passwordHash = await bcrypt.hash(password, salt);

    const user = new User({ name, email: email.toLowerCase(), passwordHash, role, photoURL });
    await user.save();

    const token = generateToken(user);

    res.status(201).json({
      message: 'User created',
      user: { id: user._id, name: user.name, email: user.email, role: user.role, photoURL: user.photoURL },
      token
    });
  } catch (err) {
    console.error('Register error:', err);
    res.status(500).json({ message: 'Server error', error: err.message });
  }
});

app.post('/api/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body;
    if (!email || !password) return res.status(400).json({ message: 'email and password required' });

    const user = await User.findOne({ email: email.toLowerCase() });
    if (!user) return res.status(401).json({ message: 'Invalid credentials' });

    const ok = await bcrypt.compare(password, user.passwordHash);
    if (!ok) return res.status(401).json({ message: 'Invalid credentials' });

    const token = generateToken(user);

    res.json({
      message: 'Login success',
      user: { id: user._id, name: user.name, email: user.email, role: user.role, photoURL: user.photoURL },
      token
    });
  } catch (err) {
    console.error('Login error:', err);
    res.status(500).json({ message: 'Server error' });
  }
});
// ----- Users (public + admin) -----

// PUBLIC → get user by email (Dashboard needs this)
app.get('/api/users/email/:email', async (req, res) => {
  try {
    const { email } = req.params;
    const user = await User.findOne({ email: email.toLowerCase() }, '-passwordHash');

    if (!user) return res.status(404).json({ message: 'User not found' });

    res.json(user);
  } catch (err) {
    console.error('Get user by email error:', err);
    res.status(500).json({ message: 'Server error' });
  }
});

// PUBLIC → check if user exists (optional)
app.get('/api/users/check/:email', async (req, res) => {
  try {
    const { email } = req.params;
    const user = await User.findOne({ email: email.toLowerCase() });

    res.json({ exists: !!user });
  } catch (err) {
    res.status(500).json({ message: 'Server error' });
  }
});

// ADMIN → get all users
app.get('/api/users', authMiddleware, requireRole('admin'), async (req, res) => {
  try {
    const users = await User.find({}, '-passwordHash').sort({ createdAt: -1 });
    res.json({ count: users.length, users });
  } catch (err) {
    console.error(err);
    res.status(500).json({ message: 'Server error' });
  }
});


// ----- Users (admin only) -----
app.get('/api/users', authMiddleware, requireRole('admin'), async (req, res) => {
  try {
    const users = await User.find({}, '-passwordHash').sort({ createdAt: -1 });
    res.json({ count: users.length, users });
  } catch (err) {
    console.error(err);
    res.status(500).json({ message: 'Server error' });
  }
});

app.patch('/api/users/:id/role', authMiddleware, requireRole('admin'), async (req, res) => {
  try {
    const { id } = req.params;
    const { role } = req.body;
    if (!['student','admin','instructor'].includes(role)) {
      return res.status(400).json({ message: 'Invalid role' });
    }
    const u = await User.findByIdAndUpdate(id, { role }, { new: true, fields: '-passwordHash' });
    if (!u) return res.status(404).json({ message: 'User not found' });
    res.json({ message: 'Role updated', user: u });
  } catch (err) {
    console.error(err);
    res.status(500).json({ message: 'Server error' });
  }
});

app.delete('/api/users/:id', authMiddleware, requireRole('admin'), async (req, res) => {
  try {
    const { id } = req.params;
    const removed = await User.findByIdAndDelete(id);
    if (!removed) return res.status(404).json({ message: 'User not found' });
    res.json({ message: 'User deleted' });
  } catch (err) {
    console.error(err);
    res.status(500).json({ message: 'Server error' });
  }
});

// ----- Courses CRUD -----

// Create course (instructor)
app.post('/api/courses', authMiddleware, requireRole('instructor'), async (req, res) => {
  try {
    const { title, description, price, seats, category, image } = req.body;
    if (!title) return res.status(400).json({ message: 'Title required' });

    const course = new Course({
      title,
      description,
      price: price || 0,
      seats: seats || 0,
      instructor: req.user.userId,
      category,
      image
    });
    await course.save();
    res.status(201).json({ message: 'Course created', course });
  } catch (err) {
    console.error(err);
    res.status(500).json({ message: 'Server error' });
  }
});

// Get all public courses (anyone)
app.get('/api/courses', async (req, res) => {
  try {
    const courses = await Course.find().populate('instructor', 'name email photoURL role');
    res.json({ count: courses.length, courses });
  } catch (err) {
    console.error(err);
    res.status(500).json({ message: 'Server error' });
  }
});

// Get single course
app.get('/api/courses/:id', async (req, res) => {
  try {
    const { id } = req.params;
    const course = await Course.findById(id).populate('instructor', 'name email photoURL role');
    if (!course) return res.status(404).json({ message: 'Course not found' });
    res.json({ course });
  } catch (err) {
    console.error(err);
    res.status(500).json({ message: 'Server error' });
  }
});

// Update course (instructor can update own course; admin can update any)
app.patch('/api/courses/:id', authMiddleware, async (req, res) => {
  try {
    const { id } = req.params;
    const updates = req.body;

    const course = await Course.findById(id);
    if (!course) return res.status(404).json({ message: 'Course not found' });

    // only instructor owner or admin
    if (req.user.role !== 'admin' && course.instructor.toString() !== req.user.userId) {
      return res.status(403).json({ message: 'Forbidden' });
    }

    Object.assign(course, updates);
    await course.save();
    res.json({ message: 'Course updated', course });
  } catch (err) {
    console.error(err);
    res.status(500).json({ message: 'Server error' });
  }
});

// Delete course (instructor own or admin)
app.delete('/api/courses/:id', authMiddleware, async (req, res) => {
  try {
    const { id } = req.params;
    const course = await Course.findById(id);
    if (!course) return res.status(404).json({ message: 'Course not found' });

    if (req.user.role !== 'admin' && course.instructor.toString() !== req.user.userId) {
      return res.status(403).json({ message: 'Forbidden' });
    }

    await course.remove();
    res.json({ message: 'Course deleted' });
  } catch (err) {
    console.error(err);
    res.status(500).json({ message: 'Server error' });
  }
});

// Instructor: get own courses
app.get('/api/instructor/courses', authMiddleware, requireRole('instructor'), async (req, res) => {
  try {
    const courses = await Course.find({ instructor: req.user.userId });
    res.json({ count: courses.length, courses });
  } catch (err) {
    console.error(err);
    res.status(500).json({ message: 'Server error' });
  }
});

// ----- Enrollment (student) -----

// Student enroll (creates enrollment; if price > 0, paid flag depends on payment)
app.post('/api/enroll/:courseId', authMiddleware, requireRole('student'), async (req, res) => {
  try {
    const { courseId } = req.params;
    const course = await Course.findById(courseId);
    if (!course) return res.status(404).json({ message: 'Course not found' });

    // check seat availability
    if (course.seats && course.enrolledCount >= course.seats) {
      return res.status(400).json({ message: 'No seats available' });
    }

    const exists = await Enrollment.findOne({ student: req.user.userId, course: courseId });
    if (exists) return res.status(409).json({ message: 'Already enrolled' });

    const enrollment = new Enrollment({
      student: req.user.userId,
      course: courseId,
      pricePaid: course.price || 0,
      paid: course.price ? false : true
    });
    await enrollment.save();

    // increment enrolledCount (optimistic)
    course.enrolledCount = (course.enrolledCount || 0) + 1;
    await course.save();

    res.status(201).json({ message: 'Enrolled', enrollment });
  } catch (err) {
    console.error(err);
    res.status(500).json({ message: 'Server error' });
  }
});

// Get student's enrollments
app.get('/api/enrollments/me', authMiddleware, requireRole('student'), async (req, res) => {
  try {
    const list = await Enrollment.find({ student: req.user.userId }).populate('course');
    res.json({ count: list.length, enrollments: list });
  } catch (err) {
    console.error(err);
    res.status(500).json({ message: 'Server error' });
  }
});

// Admin: view all enrollments
app.get('/api/enrollments', authMiddleware, requireRole('admin'), async (req, res) => {
  try {
    const list = await Enrollment.find().populate('student', 'name email').populate('course', 'title');
    res.json({ count: list.length, enrollments: list });
  } catch (err) {
    console.error(err);
    res.status(500).json({ message: 'Server error' });
  }
});

// ----- Payments (Stripe) - optional -----
// Create payment intent for a course (student). Requires STRIPE_SECRET in .env
if (STRIPE_SECRET) {
  const stripe = require('stripe')(STRIPE_SECRET);

  app.post('/api/payments/create-payment-intent', authMiddleware, requireRole('student'), async (req, res) => {
    try {
      const { courseId } = req.body;
      if (!courseId) return res.status(400).json({ message: 'courseId required' });

      const course = await Course.findById(courseId);
      if (!course) return res.status(404).json({ message: 'Course not found' });
      const amount = Math.round((course.price || 0) * 100); // in cents

      const paymentIntent = await stripe.paymentIntents.create({
        amount,
        currency: 'usd',
        metadata: { courseId: course._id.toString(), studentId: req.user.userId }
      });

      res.json({ clientSecret: paymentIntent.client_secret });
    } catch (err) {
      console.error('Stripe error:', err);
      res.status(500).json({ message: 'Stripe error', error: err.message });
    }
  });

  // webhook endpoint would be added here (if you want to listen for completed payments)
} else {
  app.post('/api/payments/create-payment-intent', (req, res) => {
    res.status(501).json({ message: 'Stripe not configured. Add STRIPE_SECRET to .env to enable payments.' });
  });
}

// catch-all
app.use((req, res) => {
  res.status(404).json({ message: 'Not found' });
});

// start server
app.listen(PORT, () => {
  console.log(`Course Master server is running on port ${PORT}`);
});
