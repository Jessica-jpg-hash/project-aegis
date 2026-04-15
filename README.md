# Project Aegis — Setup Guide

## Step 1 — Get the files

Put `server.js`, `package.json`, `.env`, and `index.html` all in the same folder, e.g. `project-aegis/`.

---

## Step 2 — Create your MongoDB Atlas account (free)

1. Go to https://cloud.mongodb.com and click **"Try Free"**
2. Register with your email
3. Choose **"M0 Free Tier"** when asked to deploy a cluster
4. Pick any cloud region (e.g. AWS Mumbai) → click **"Create"**
5. Wait ~2 minutes for the cluster to be ready

---

## Step 3 — Create a database user

1. In Atlas, go to **Database Access** (left sidebar)
2. Click **"Add New Database User"**
3. Choose **Password** authentication
4. Set a username (e.g. `aegis-user`) and a strong password
5. Under "Built-in Role" select **"Atlas Admin"**
6. Click **"Add User"**

---

## Step 4 — Whitelist your IP address

1. Go to **Network Access** (left sidebar)
2. Click **"Add IP Address"**
3. Click **"Add Current IP Address"** → Confirm
   *(Or click "Allow Access from Anywhere" for the demo — 0.0.0.0/0)*

---

## Step 5 — Get your connection string

1. Go to **Database** (left sidebar) → Click **"Connect"** on your cluster
2. Choose **"Connect your application"**
3. Select **Driver: Node.js**, Version: **5.5 or later**
4. Copy the connection string — it looks like:
   ```
   mongodb+srv://aegis-user:<password>@cluster0.xxxxx.mongodb.net/?retryWrites=true&w=majority
   ```
5. Replace `<password>` with your actual password from Step 3

---

## Step 6 — Configure your .env file

Copy `.env.example` to `.env`:

```bash
cp .env.example .env
```

Open `.env` and paste your connection string:

```
MONGO_URI=mongodb+srv://aegis-user:yourpassword@cluster0.xxxxx.mongodb.net/aegis?retryWrites=true&w=majority
JWT_SECRET=aegis_super_secret_key_change_me_2026
PORT=5000
```

**Note:** Add `/aegis` before the `?` in the connection string — this is the database name.

---

## Step 7 — Install dependencies and run

Open a terminal in your project folder:

```bash
npm install
node server.js
```

You should see:
```
✅ Connected to MongoDB Atlas
🚀 Project Aegis backend running on http://localhost:5000
```

---

## Step 8 — Open the frontend

Open `index.html` directly in your browser (double-click it), or serve it:

```bash
# Option A: just open the file
open index.html

# Option B: use a simple HTTP server
npx serve .
```

---

## How to demo for your capstone

1. Register two accounts (e.g. alice / bob)
2. **Messaging:** Log in as alice, send an encrypted message to bob. Show the ciphertext preview before sending. Log in as bob, open the message, decrypt with the correct key. Try wrong key to show failure.
3. **Storage:** Upload any file with a key. Copy its hash. Go to Integrity Check, upload the same file + paste hash → PASS. Upload a different file + same hash → FAIL.
4. **MongoDB Atlas:** Open Atlas → Browse Collections → show your `messages`, `files`, `integritylogs` collections. Point out ciphertext stored — no plaintext anywhere.

---

## MongoDB Collections created automatically

| Collection | Contents |
|---|---|
| `users` | username + bcrypt-hashed password |
| `messages` | from, to, AES ciphertext, SHA-256 hash, timestamp |
| `files` | owner, filename, size, AES ciphertext, SHA-256 hash, timestamp |
| `integritylogs` | user, filename, expectedHash, computedHash, passed, timestamp |
