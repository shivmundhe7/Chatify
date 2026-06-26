const express = require('express');
const http = require('http');
const { Server } = require('socket.io');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const crypto = require('crypto');
const path = require('path');

const app = express();
const server = http.createServer(app);

// Use Helmet to secure HTTP headers (XSS protection, Content Security Policy)
app.use(helmet({
    contentSecurityPolicy: {
        directives: {
            defaultSrc: ["'self'"],
            scriptSrc: ["'self'", "'unsafe-inline'"], // Allowed for inline layout scripts
            styleSrc: ["'self'", "'unsafe-inline'", "https://fonts.googleapis.com"],
            fontSrc: ["'self'", "https://fonts.gstatic.com"],
            connectSrc: ["'self'", "ws:", "wss:"] // Allow WebSockets
        }
    }
}));

// Serve static files from the public folder
app.use(express.static(path.join(__dirname, 'public')));

// Rate limiting to prevent Brute Force attacks on connection endpoints
const limiter = rateLimit({
    windowMs: 15 * 60 * 1000, // 15 minutes
    max: 100, // Limit each IP to 100 requests per window
    message: "Too many requests from this IP, access locked."
});
app.use(limiter);

const io = new Server(server, {
    cors: { origin: "*" }
});

// In-memory data store for active rooms
// Format: { roomHash: { users: [id1, id2], createdAt: timestamp } }
const activeRooms = new Map();

// Helper to hash room codes securely on the server side
function hashRoomCode(code) {
    return crypto.createHash('sha256').update(code).digest('hex');
}

io.on('connection', (socket) => {
    let currentRoom = null;
    let lastMessageTime = Date.now();

    // Handle user trying to join a room
    socket.on('join-room', (rawCode) => {
        if (!rawCode || typeof rawCode !== 'string' || rawCode.trim().length === 0) {
            return socket.emit('error-msg', 'Invalid terminal access code.');
        }

        const roomHash = hashRoomCode(rawCode.trim());
        const room = activeRooms.get(roomHash) || { users: [], createdAt: Date.now() };

        // Max 2 users per room constraint
        if (room.users.length >= 2) {
            return socket.emit('room-full', 'Access Denied: Room capacity maxed out (2/2).');
        }

        currentRoom = roomHash;
        room.users.push(socket.id);
        activeRooms.set(roomHash, room);

        socket.join(roomHash);
        
        // Notify the user they successfully joined
        socket.emit('joined', { roomHash, userIndex: room.users.length });

        // If room now has exactly 2 users, trigger key exchange protocol
        if (room.users.length === 2) {
            io.to(roomHash).emit('room-ready');
        }
    });

    // Relay Diffie-Hellman cryptographic public keys between the 2 clients
    socket.on('key-exchange', (data) => {
        if (!currentRoom) return;
        socket.to(currentRoom).emit('key-exchange', data);
    });

    // Relay encrypted messages payload
    socket.on('secure-message', (payload) => {
        if (!currentRoom) return;

        // Anti-Spam / Flooding Guard
        const now = Date.now();
        if (now - lastMessageTime < 250) { // Max 4 messages per second
            return socket.emit('error-msg', 'Flood control triggered. Slow down transmission.');
        }
        lastMessageTime = now;

        // Broadcast the encrypted envelope to the other user in the room
        socket.to(currentRoom).emit('secure-message', payload);
    });

    // Notify peer of typing state
    socket.on('typing', (isTyping) => {
        if (currentRoom) {
            socket.to(currentRoom).emit('peer-typing', isTyping);
        }
    });

    // Handle unexpected disconnects or closure
    socket.on('disconnect', () => {
        if (currentRoom && activeRooms.has(currentRoom)) {
            const room = activeRooms.get(currentRoom);
            room.users = room.users.filter(id => id !== socket.id);
            
            if (room.users.length === 0) {
                activeRooms.delete(currentRoom); // Self-destruct empty room completely
            } else {
                io.to(currentRoom).emit('peer-disconnected');
            }
        }
    });
});

const PORT = process.env.PORT || 3000;
server.listen(PORT, () => {
    console.log(`[SYS_READY] Kali-Terminal Secure core operating on port ${PORT}`);
});