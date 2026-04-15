// ─────────────────────────────────────────
// Project Aegis — Backend Server
// Node.js + Express + MongoDB Atlas
// ─────────────────────────────────────────

require("dotenv").config();
const express = require("express");
const mongoose = require("mongoose");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const cors = require("cors");
const CryptoJS = require("crypto-js");
const multer = require("multer");

const app = express();
const upload = multer({ limits: { fileSize: 10 * 1024 * 1024 } }); // 10MB limit

app.use(cors());
app.use(express.json({ limit: "20mb" }));

// ─────────────────────────────────────────
// MONGODB CONNECTION
// ─────────────────────────────────────────
mongoose
  .connect(process.env.MONGO_URI)
  .then(() => console.log("✅ Connected to MongoDB Atlas"))
  .catch((err) => console.error("❌ MongoDB connection error:", err));

// ─────────────────────────────────────────
// SCHEMAS & MODELS
// ─────────────────────────────────────────

// User
const userSchema = new mongoose.Schema({
  username: { type: String, required: true, unique: true, trim: true },
  password: { type: String, required: true },
  createdAt: { type: Date, default: Date.now },
});

const User = mongoose.model("User", userSchema);

// Message — stored as ciphertext only
const messageSchema = new mongoose.Schema({
  from: { type: String, required: true },
  to: { type: String, required: true },
  ciphertext: { type: String, required: true },   // AES-encrypted content
  hash: { type: String, required: true },          // SHA-256 of original plaintext
  createdAt: { type: Date, default: Date.now },
});

const Message = mongoose.model("Message", messageSchema);

// File — stored as encrypted base64 content
const fileSchema = new mongoose.Schema({
  owner: { type: String, required: true },
  filename: { type: String, required: true },
  size: { type: Number, required: true },
  mimetype: { type: String },
  ciphertext: { type: String, required: true },   // AES-encrypted file content
  hash: { type: String, required: true },          // SHA-256 of original file
  createdAt: { type: Date, default: Date.now },
});

const File = mongoose.model("File", fileSchema);

// Integrity Log
const integrityLogSchema = new mongoose.Schema({
  user: { type: String, required: true },
  filename: { type: String, required: true },
  expectedHash: { type: String, required: true },
  computedHash: { type: String, required: true },
  passed: { type: Boolean, required: true },
  checkedAt: { type: Date, default: Date.now },
});

const IntegrityLog = mongoose.model("IntegrityLog", integrityLogSchema);

// ─────────────────────────────────────────
// MIDDLEWARE: Verify JWT
// ─────────────────────────────────────────
function authMiddleware(req, res, next) {
  const token = req.headers.authorization?.split(" ")[1];
  if (!token) return res.status(401).json({ error: "No token provided" });
  try {
    req.user = jwt.verify(token, process.env.JWT_SECRET);
    next();
  } catch {
    res.status(401).json({ error: "Invalid or expired token" });
  }
}

// ─────────────────────────────────────────
// AUTH ROUTES
// ─────────────────────────────────────────

// POST /api/auth/register
app.post("/api/auth/register", async (req, res) => {
  const { username, password } = req.body;
  if (!username || !password)
    return res.status(400).json({ error: "Username and password required" });

  try {
    const existing = await User.findOne({ username });
    if (existing) return res.status(409).json({ error: "Username already exists" });

    const hashed = await bcrypt.hash(password, 10);
    const user = await User.create({ username, password: hashed });

    const token = jwt.sign({ username }, process.env.JWT_SECRET, { expiresIn: "24h" });
    res.json({ message: "Registered successfully", token, username });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// POST /api/auth/login
app.post("/api/auth/login", async (req, res) => {
  const { username, password } = req.body;
  if (!username || !password)
    return res.status(400).json({ error: "Username and password required" });

  try {
    const user = await User.findOne({ username });
    if (!user) return res.status(404).json({ error: "User not found" });

    const match = await bcrypt.compare(password, user.password);
    if (!match) return res.status(401).json({ error: "Incorrect password" });

    const token = jwt.sign({ username }, process.env.JWT_SECRET, { expiresIn: "24h" });
    res.json({ message: "Login successful", token, username });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// GET /api/auth/users — list usernames (for recipient lookup)
app.get("/api/auth/users", authMiddleware, async (req, res) => {
  const users = await User.find({}, "username -_id");
  res.json(users.map((u) => u.username));
});

// ─────────────────────────────────────────
// MESSAGING ROUTES
// ─────────────────────────────────────────

// POST /api/messages/send
// Client sends: { to, ciphertext, hash }
// Plaintext never reaches the server — encryption happens on the frontend
app.post("/api/messages/send", authMiddleware, async (req, res) => {
  const { to, ciphertext, hash } = req.body;
  if (!to || !ciphertext || !hash)
    return res.status(400).json({ error: "Missing fields" });

  try {
    const recipient = await User.findOne({ username: to });
    if (!recipient) return res.status(404).json({ error: `User "${to}" not found` });

    const msg = await Message.create({
      from: req.user.username,
      to,
      ciphertext,
      hash,
    });

    res.json({ message: "Message sent", id: msg._id });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// GET /api/messages — get inbox + sent for current user
app.get("/api/messages", authMiddleware, async (req, res) => {
  try {
    const messages = await Message.find({
      $or: [{ from: req.user.username }, { to: req.user.username }],
    }).sort({ createdAt: -1 });

    res.json(messages);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// DELETE /api/messages/:id
app.delete("/api/messages/:id", authMiddleware, async (req, res) => {
  try {
    const msg = await Message.findById(req.params.id);
    if (!msg) return res.status(404).json({ error: "Message not found" });
    if (msg.from !== req.user.username && msg.to !== req.user.username)
      return res.status(403).json({ error: "Unauthorized" });

    await msg.deleteOne();
    res.json({ message: "Deleted" });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ─────────────────────────────────────────
// FILE STORAGE ROUTES
// ─────────────────────────────────────────

// POST /api/files/upload
// Client sends: { filename, size, mimetype, ciphertext, hash }
// File is already encrypted on the frontend before upload
app.post("/api/files/upload", authMiddleware, async (req, res) => {
  const { filename, size, mimetype, ciphertext, hash } = req.body;
  if (!filename || !ciphertext || !hash)
    return res.status(400).json({ error: "Missing fields" });

  try {
    const file = await File.create({
      owner: req.user.username,
      filename,
      size,
      mimetype,
      ciphertext,
      hash,
    });

    res.json({ message: "File stored", id: file._id, hash });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// GET /api/files — list files for current user
app.get("/api/files", authMiddleware, async (req, res) => {
  try {
    // Return metadata only (not the full ciphertext) for listing
    const files = await File.find({ owner: req.user.username })
      .select("-ciphertext")
      .sort({ createdAt: -1 });

    res.json(files);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// GET /api/files/:id — get full file with ciphertext for decryption
app.get("/api/files/:id", authMiddleware, async (req, res) => {
  try {
    const file = await File.findById(req.params.id);
    if (!file) return res.status(404).json({ error: "File not found" });
    if (file.owner !== req.user.username)
      return res.status(403).json({ error: "Unauthorized" });

    res.json(file);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// DELETE /api/files/:id
app.delete("/api/files/:id", authMiddleware, async (req, res) => {
  try {
    const file = await File.findById(req.params.id);
    if (!file) return res.status(404).json({ error: "File not found" });
    if (file.owner !== req.user.username)
      return res.status(403).json({ error: "Unauthorized" });

    await file.deleteOne();
    res.json({ message: "File deleted" });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ─────────────────────────────────────────
// INTEGRITY ROUTES
// ─────────────────────────────────────────

// POST /api/integrity/check
app.post("/api/integrity/check", authMiddleware, async (req, res) => {
  const { filename, expectedHash, computedHash } = req.body;
  if (!filename || !expectedHash || !computedHash)
    return res.status(400).json({ error: "Missing fields" });

  const passed = expectedHash === computedHash;

  try {
    const log = await IntegrityLog.create({
      user: req.user.username,
      filename,
      expectedHash,
      computedHash,
      passed,
    });

    res.json({ passed, log });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// GET /api/integrity/log — get check history for current user
app.get("/api/integrity/log", authMiddleware, async (req, res) => {
  try {
    const logs = await IntegrityLog.find({ user: req.user.username })
      .sort({ checkedAt: -1 })
      .limit(20);

    res.json(logs);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ─────────────────────────────────────────
// STATS ROUTE
// ─────────────────────────────────────────
app.get("/api/stats", authMiddleware, async (req, res) => {
  const u = req.user.username;
  const [msgs, files, checks] = await Promise.all([
    Message.countDocuments({ $or: [{ from: u }, { to: u }] }),
    File.countDocuments({ owner: u }),
    IntegrityLog.countDocuments({ user: u }),
  ]);
  res.json({ messages: msgs, files, integrityChecks: checks });
});

// ─────────────────────────────────────────
// START SERVER
// ─────────────────────────────────────────
const PORT = process.env.PORT || 5000;
app.listen(PORT, () => {
  console.log(`🚀 Project Aegis backend running on http://localhost:${PORT}`);
  console.log(`   MongoDB: ${process.env.MONGO_URI ? "configured ✅" : "NOT SET ❌"}`);
});
