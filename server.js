require('dotenv').config();
const express = require('express');
const http = require('http');
const { Server } = require('socket.io');
const Database = require('better-sqlite3');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const path = require('path');

const app = express();
const server = http.createServer(app);
const io = new Server(server, { cors: { origin: '*' } });

const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'chroma-super-secret-key-change-me';

app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

// ==========================================
// 1. DATABASE SETUP (SQLite)
// ==========================================
const db = new Database('chroma.db');

db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    streak INTEGER DEFAULT 0,
    last_daily_date TEXT DEFAULT NULL,
    best_score INTEGER DEFAULT 0,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  );

  CREATE TABLE IF NOT EXISTS daily_challenges (
    date_str TEXT PRIMARY KEY,
    colors_json TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS scores (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER,
    mode TEXT NOT NULL,
    difficulty TEXT NOT NULL,
    total_score INTEGER NOT NULL,
    rounds_json TEXT NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(user_id) REFERENCES users(id)
  );
`);

const BADGE_MILESTONES = [5, 10, 50, 100, 500, 1000, 5000];

// ==========================================
// 2. COLOR & SCORING ENGINE (HSB / HSL)
// ==========================================
function generateRandomColor(difficulty = 'medium') {
  const h = Math.floor(Math.random() * 360);
  let s, b;

  if (difficulty === 'easy') {
    s = Math.floor(55 + Math.random() * 45); // Vivid colors
    b = Math.floor(45 + Math.random() * 50);
  } else if (difficulty === 'hard') {
    s = Math.floor(5 + Math.random() * 95);  // Subtle pastels & dark shades
    b = Math.floor(12 + Math.random() * 85);
  } else {
    s = Math.floor(25 + Math.random() * 70);
    b = Math.floor(25 + Math.random() * 70);
  }

  return { h, s, b };
}

function generateRoundSet(difficulty = 'medium', count = 5) {
  return Array.from({ length: count }, () => generateRandomColor(difficulty));
}

function getTodayUTC() {
  return new Date().toISOString().split('T')[0];
}

function getDailyColors() {
  const today = getTodayUTC();
  let row = db.prepare('SELECT colors_json FROM daily_challenges WHERE date_str = ?').get(today);

  if (!row) {
    const colors = generateRoundSet('medium', 5);
    db.prepare('INSERT INTO daily_challenges (date_str, colors_json) VALUES (?, ?)').run(
      today,
      JSON.stringify(colors)
    );
    return colors;
  }
  return JSON.parse(row.colors_json);
}

// Perceptual-weighted HSB distance -> 0 to 1000 points per round
function calculateRoundScore(target, guess) {
  const hueDiff = Math.min(Math.abs(target.h - guess.h), 360 - Math.abs(target.h - guess.h)) / 180;
  const satDiff = Math.abs(target.s - guess.s) / 100;
  const briDiff = Math.abs(target.b - guess.b) / 100;

  // Hue difference matters less when saturation or brightness is very low
  const effectiveSat = (target.s + guess.s) / 200;
  const weightedError = Math.sqrt(
    Math.pow(hueDiff * effectiveSat * 1.4, 2) +
    Math.pow(satDiff * 0.9, 2) +
    Math.pow(briDiff * 1.1, 2)
  );

  const accuracy = Math.max(0, 1 - weightedError);
  const score = Math.round(Math.pow(accuracy, 1.35) * 1000);
  return { score, accuracy: Math.round(accuracy * 100) };
}

// ==========================================
// 3. AUTHENTICATION MIDDLEWARE & ROUTES
// ==========================================
function authenticateToken(req, res, next) {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];
  if (!token) {
    req.user = null;
    return next();
  }

  jwt.verify(token, JWT_SECRET, (err, user) => {
    req.user = err ? null : user;
    next();
  });
}

// Sign up (Matches "Sign in" / register modal)
app.post('/api/auth/register', async (req, res) => {
  const { username, password } = req.body;
  if (!username || !password || password.length < 4) {
    return res.status(400).json({ error: 'Username and password (min 4 chars) required.' });
  }

  try {
    const hash = await bcrypt.hash(password, 10);
    const stmt = db.prepare('INSERT INTO users (username, password_hash) VALUES (?, ?)');
    const info = stmt.run(username.trim(), hash);

    const token = jwt.sign({ id: info.lastInsertRowid, username: username.trim() }, JWT_SECRET, {
      expiresIn: '30d',
    });

    res.json({
      token,
      user: { id: info.lastInsertRowid, username: username.trim(), streak: 0, badges: [] },
    });
  } catch (err) {
    if (err.code === 'SQLITE_CONSTRAINT_UNIQUE') {
      return res.status(409).json({ error: 'Username already taken.' });
    }
    res.status(500).json({ error: 'Server error during registration.' });
  }
});

// Log in
app.post('/api/auth/login', async (req, res) => {
  const { username, password } = req.body;
  const user = db.prepare('SELECT * FROM users WHERE username = ?').get(username?.trim());

  if (!user || !(await bcrypt.compare(password, user.password_hash))) {
    return res.status(401).json({ error: 'Invalid username or password.' });
  }

  const token = jwt.sign({ id: user.id, username: user.username }, JWT_SECRET, { expiresIn: '30d' });
  const earnedBadges = BADGE_MILESTONES.filter((m) => user.streak >= m);

  res.json({
    token,
    user: {
      id: user.id,
      username: user.username,
      streak: user.streak,
      bestScore: user.best_score,
      badges: earnedBadges,
    },
  });
});

// Get current user profile & streak badges
app.get('/api/me', authenticateToken, (req, res) => {
  if (!req.user) return res.status(401).json({ error: 'Not logged in' });

  const user = db.prepare('SELECT * FROM users WHERE id = ?').get(req.user.id);
  if (!user) return res.status(404).json({ error: 'User not found' });

  // Reset streak if user missed yesterday
  const today = getTodayUTC();
  const yesterday = new Date(Date.now() - 86400000).toISOString().split('T')[0];
  let currentStreak = user.streak;

  if (user.last_daily_date && user.last_daily_date !== today && user.last_daily_date !== yesterday) {
    currentStreak = 0;
    db.prepare('UPDATE users SET streak = 0 WHERE id = ?').run(user.id);
  }

  res.json({
    id: user.id,
    username: user.username,
    streak: currentStreak,
    playedDailyToday: user.last_daily_date === today,
    bestScore: user.best_score,
    badges: BADGE_MILESTONES.filter((m) => currentStreak >= m),
  });
});

// ==========================================
// 4. GAMEPLAY ENDPOINTS (SOLO & DAILY)
// ==========================================

// Start a Solo or Daily game
app.get('/api/game/start', authenticateToken, (req, res) => {
  const mode = req.query.mode === 'daily' ? 'daily' : 'solo';
  const difficulty = ['easy', 'medium', 'hard'].includes(req.query.difficulty)
    ? req.query.difficulty
    : 'medium';

  const colors = mode === 'daily' ? getDailyColors() : generateRoundSet(difficulty, 5);

  // Sign the target colors in a short-lived game token so clients can't inspect/cheat easily
  // Or send directly if your frontend renders the target swatch client-side during memorize phase:
  res.json({
    mode,
    difficulty,
    date: mode === 'daily' ? getTodayUTC() : null,
    rounds: colors, // [{ h, s, b }, ...]
  });
});

// Submit completed 5-round game & update streaks/badges
app.post('/api/game/submit', authenticateToken, (req, res) => {
  const { mode, difficulty, targets, guesses } = req.body;

  if (!Array.isArray(targets) || !Array.isArray(guesses) || targets.length !== 5) {
    return res.status(400).json({ error: 'Invalid round data.' });
  }

  const results = targets.map((target, i) => {
    const guess = guesses[i] || { h: 0, s: 0, b: 0 };
    const { score, accuracy } = calculateRoundScore(target, guess);
    return { round: i + 1, target, guess, score, accuracy };
  });

  const totalScore = results.reduce((sum, r) => sum + r.score, 0);
  let streakUpdate = null;

  if (req.user) {
    const user = db.prepare('SELECT * FROM users WHERE id = ?').get(req.user.id);
    if (user) {
      db.prepare(
        'INSERT INTO scores (user_id, mode, difficulty, total_score, rounds_json) VALUES (?, ?, ?, ?, ?)'
      ).run(user.id, mode || 'solo', difficulty || 'medium', totalScore, JSON.stringify(results));

      if (totalScore > user.best_score) {
        db.prepare('UPDATE users SET best_score = ? WHERE id = ?').run(totalScore, user.id);
      }

      // Handle Daily Streak Increment
      if (mode === 'daily') {
        const today = getTodayUTC();
        const yesterday = new Date(Date.now() - 86400000).toISOString().split('T')[0];

        if (user.last_daily_date !== today) {
          const newStreak = user.last_daily_date === yesterday ? user.streak + 1 : 1;
          db.prepare('UPDATE users SET streak = ?, last_daily_date = ? WHERE id = ?').run(
            newStreak,
            today,
            user.id
          );
          streakUpdate = {
            streak: newStreak,
            badges: BADGE_MILESTONES.filter((m) => newStreak >= m),
          };
        } else {
          streakUpdate = {
            streak: user.streak,
            badges: BADGE_MILESTONES.filter((m) => user.streak >= m),
          };
        }
      }
    }
  }

  res.json({
    totalScore,
    maxScore: 5000,
    results,
    streakUpdate,
  });
});

// ==========================================
// 5. REAL-TIME MULTIPLAYER (SOCKET.IO)
// ==========================================
const rooms = new Map();

function createRoomCode() {
  return crypto.randomBytes(3).toString('hex').toUpperCase(); // e.g., "A4F91C"
}

io.on('connection', (socket) => {
  // Create a new multiplayer lobby
  socket.on('create_room', ({ playerName, difficulty }) => {
    const roomCode = createRoomCode();
    const diff = ['easy', 'medium', 'hard'].includes(difficulty) ? difficulty : 'medium';

    const room = {
      code: roomCode,
      difficulty: diff,
      rounds: generateRoundSet(diff, 5),
      currentRound: 0,
      status: 'waiting', // waiting | playing | finished
      players: [
        {
          id: socket.id,
          name: playerName || 'Host',
          score: 0,
          roundSubmitted: false,
        },
      ],
    };

    rooms.set(roomCode, room);
    socket.join(roomCode);
    socket.emit('room_created', {
      roomCode,
      inviteUrl: `${process.env.BASE_URL || 'http://localhost:3000'}/?room=${roomCode}`,
      players: room.players,
    });
  });

  // Join an existing room via invite link or code
  socket.on('join_room', ({ roomCode, playerName }) => {
    const code = roomCode?.toUpperCase().trim();
    const room = rooms.get(code);

    if (!room) {
      return socket.emit('room_error', { message: 'Room not found or expired.' });
    }
    if (room.status !== 'waiting') {
      return socket.emit('room_error', { message: 'Match already in progress.' });
    }

    room.players.push({
      id: socket.id,
      name: playerName || `Player ${room.players.length + 1}`,
      score: 0,
      roundSubmitted: false,
    });

    socket.join(code);
    io.to(code).emit('room_updated', {
      roomCode: code,
      players: room.players,
      difficulty: room.difficulty,
    });
  });

  // Host starts the match
  socket.on('start_match', ({ roomCode }) => {
    const room = rooms.get(roomCode);
    if (!room) return;

    room.status = 'playing';
    room.currentRound = 1;
    io.to(roomCode).emit('match_started', {
      rounds: room.rounds,
      difficulty: room.difficulty,
    });
  });

  // Player locks in a guess for the current round
  socket.on('submit_round', ({ roomCode, roundIndex, guess }) => {
    const room = rooms.get(roomCode);
    if (!room || room.status !== 'playing') return;

    const player = room.players.find((p) => p.id === socket.id);
    const target = room.rounds[roundIndex];
    if (!player || !target || player.roundSubmitted) return;

    const { score, accuracy } = calculateRoundScore(target, guess);
    player.score += score;
    player.roundSubmitted = true;

    // Broadcast updated live scoreboard (#liveScoreList)
    io.to(roomCode).emit('scoreboard_update', {
      players: room.players.map((p) => ({
        name: p.name,
        score: p.score,
        done: p.roundSubmitted,
      })),
    });

    // If all players finished this round, advance to next round or finish
    if (room.players.every((p) => p.roundSubmitted)) {
      room.players.forEach((p) => (p.roundSubmitted = false));

      if (roundIndex + 1 >= room.rounds.length) {
        room.status = 'finished';
        io.to(roomCode).emit('match_finished', {
          standings: [...room.players].sort((a, b) => b.score - a.score),
        });
      } else {
        room.currentRound = roundIndex + 2;
        io.to(roomCode).emit('next_round', { roundIndex: roundIndex + 1 });
      }
    }
  });

  socket.on('disconnect', () => {
    for (const [code, room] of rooms.entries()) {
      const idx = room.players.findIndex((p) => p.id === socket.id);
      if (idx !== -1) {
        room.players.splice(idx, 1);
        if (room.players.length === 0) {
          rooms.delete(code);
        } else {
          io.to(code).emit('scoreboard_update', { players: room.players });
        }
      }
    }
  });
});

server.listen(PORT, () => {
  console.log(`CHROMA server running on http://localhost:${PORT}`);
});
