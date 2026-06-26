const socket = io();

// UI View Outlets
const authView = document.getElementById('auth-view');
const chatView = document.getElementById('chat-view');
const roomCodeInput = document.getElementById('room-code-input');
const usernameInput = document.getElementById('username-input');
const joinBtn = document.getElementById('join-btn');
const authErr = document.getElementById('auth-err');
const chatOutput = document.getElementById('chat-output');
const messageInput = document.getElementById('message-input');
const sendBtn = document.getElementById('send-btn');
const clearBtn = document.getElementById('clear-btn');
const statusBadge = document.getElementById('status-badge');
const typingIndicator = document.getElementById('typing-indicator');

// E2EE Key Pair References
let localKeyPair = null;
let sharedSecretKey = null;
let roomToken = null;
let typingTimeout = null;
let localUsername = "YOU";
let peerUsername = "PEER";
let pendingEncryptedMessages = [];

/**
 * 1. Initialize Key Exchange Protocol (ECDH) via Web Crypto APIs
 */
async function generateECDHKeyPair() {
    return await window.crypto.subtle.generateKey(
        { name: "ECDH", namedCurve: "P-256" },
        false, // Key cannot be extracted globally via console
        ["deriveKey", "deriveBits"]
    );
}

async function exportPublicKey(key) {
    const exported = await window.crypto.subtle.exportKey("spki", key);
    return b64Encode(exported);
}

async function importPeerPublicKey(b64Key) {
    const arrayBuffer = b64Decode(b64Key);
    return await window.crypto.subtle.importKey(
        "spki",
        arrayBuffer,
        { name: "ECDH", namedCurve: "P-256" },
        true,
        []
    );
}

async function deriveSharedSecret(privateKey, publicPeerKey) {
    return await window.crypto.subtle.deriveKey(
        { name: "ECDH", public: publicPeerKey },
        privateKey,
        { name: "AES-GCM", length: 256 },
        false, // Keep un-extractable
        ["encrypt", "decrypt"]
    );
}

/**
 * 2. E2EE Symmetry Encrypt/Decrypt Functions
 */
async function encryptPayload(plainText, key) {
    const encoder = new TextEncoder();
    const encodedData = encoder.encode(plainText);
    const iv = window.crypto.getRandomValues(new Uint8Array(12)); // 96-bit unique IV nonce

    const cipherBuffer = await window.crypto.subtle.encrypt(
        { name: "AES-GCM", iv: iv },
        key,
        encodedData
    );

    return {
        ciphertext: b64Encode(cipherBuffer),
        iv: b64Encode(iv.buffer)
    };
}

async function decryptPayload(ciphertextB64, ivB64, key) {
    try {
        const cipherBuffer = b64Decode(ciphertextB64);
        const iv = new Uint8Array(b64Decode(ivB64));

        const decryptedBuffer = await window.crypto.subtle.decrypt(
            { name: "AES-GCM", iv: iv },
            key,
            cipherBuffer
        );

        return new TextDecoder().decode(decryptedBuffer);
    } catch (e) {
        return "⚠️ Decryption Failure: Keys do not match or integrity compromised.";
    }
}

// Byte encoding helpers
function b64Encode(buf) {
    return btoa(String.fromCharCode(...new Uint8Array(buf)));
}
function b64Decode(str) {
    return Uint8Array.from(atob(str), c => c.charCodeAt(0)).buffer;
}

/**
 * 3. App Logic & Dom Engine
 */
joinBtn.addEventListener('click', async () => {
    const roomCode = roomCodeInput.value.trim();
    const username = usernameInput.value.trim();
    if (!username) {
        authErr.innerText = "Error: Username/Alias cannot be empty.";
        return;
    }
    if (!roomCode) {
        authErr.innerText = "Error: Input string cannot be empty.";
        return;
    }
    localUsername = username;
    try {
        joinBtn.disabled = true;
        joinBtn.innerText = "> GENERATING KEYS...";
        localKeyPair = await generateECDHKeyPair();
        socket.emit('join-room', roomCode);
    } catch (err) {
        authErr.innerText = "Crypto generation failed: " + err.message;
        joinBtn.disabled = false;
        joinBtn.innerText = "> CONNECT INSTANCE";
    }
});

socket.on('joined', ({ roomHash, userIndex }) => {
    roomToken = roomHash;
    authView.style.display = 'none';
    chatView.style.display = 'flex';
    statusBadge.innerText = `[CONNECTED - WAITING FOR PEER]`;
    statusBadge.style.color = "#ffaa00";

    appendSystemMessage(`Secure Instance created for [${localUsername}]. Room seed hashed.`);
});

socket.on('room-ready', async () => {
    statusBadge.innerText = `[LINK COMPROMISE PROOF - INITIALIZING E2EE]`;
    // Exchange exported raw base64 string public key components
    const pubKeyB64 = await exportPublicKey(localKeyPair.publicKey);
    socket.emit('key-exchange', pubKeyB64);
});

socket.on('key-exchange', async (peerPublicKeyB64) => {
    const peerPublicKey = await importPeerPublicKey(peerPublicKeyB64);
    // Locally compute mathematical symmetric key derived solely on individual items
    sharedSecretKey = await deriveSharedSecret(localKeyPair.privateKey, peerPublicKey);
    
    statusBadge.innerText = `[SECURE - AES-GCM ACTIVE]`;
    statusBadge.style.color = "var(--neon-green)";
    
    messageInput.removeAttribute('disabled');
    sendBtn.removeAttribute('disabled');
    appendSystemMessage("Tunnel active. E2EE cryptographic channels safely derived.");

    // Instantly send local username to the peer over the E2EE channel
    try {
        const handshakeObj = { type: 'handshake', username: localUsername };
        const encryptedHandshake = await encryptPayload(JSON.stringify(handshakeObj), sharedSecretKey);
        socket.emit('secure-message', encryptedHandshake);
    } catch (err) {
        console.error("Failed to send handshake:", err);
    }

    // Process any queued encrypted messages received during derivation
    const queue = [...pendingEncryptedMessages];
    pendingEncryptedMessages = [];
    for (const payload of queue) {
        await processIncomingPayload(payload);
    }
});

// Outbound Message Execution Handler
async function dispatchMessage() {
    const rawText = messageInput.value.trim();
    if (!rawText || !sharedSecretKey) return;

    // Secure XSS Stripping before any local pipeline rendering
    const sanitizedText = rawText.replace(/</g, "&lt;").replace(/>/g, "&gt;");
    
    const messageObj = {
        type: 'chat',
        text: sanitizedText,
        sender: localUsername
    };

    // Encrypt the payload locally using AES-GCM
    const encryptedPayload = await encryptPayload(JSON.stringify(messageObj), sharedSecretKey);
    
    socket.emit('secure-message', encryptedPayload);
    
    appendChatMessage("YOU", sanitizedText, 'local');
    messageInput.value = '';
    socket.emit('typing', false);
}

sendBtn.addEventListener('click', dispatchMessage);
messageInput.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') dispatchMessage();
    
    // Dynamic typing state trigger
    if (socket) {
        socket.emit('typing', true);
        clearTimeout(typingTimeout);
        typingTimeout = setTimeout(() => socket.emit('typing', false), 2000);
    }
});

// Helper to safely decrypt and process E2EE payloads
async function processIncomingPayload(payload) {
    try {
        const plainText = await decryptPayload(payload.ciphertext, payload.iv, sharedSecretKey);
        const data = JSON.parse(plainText);
        
        if (data.type === 'handshake') {
            peerUsername = data.username;
            appendSystemMessage(`Connected to peer: [${peerUsername}]`);
        } else if (data.type === 'chat') {
            appendChatMessage(data.sender || "PEER", data.text, 'peer');
        }
    } catch (e) {
        // Handle fallback if non-JSON was sent
        appendChatMessage("PEER", plainText, 'peer');
    }
}

// Inbound Payload Processing Pipeline
socket.on('secure-message', async (payload) => {
    if (!sharedSecretKey) {
        pendingEncryptedMessages.push(payload);
        return;
    }
    await processIncomingPayload(payload);
});

socket.on('peer-typing', (isTyping) => {
    typingIndicator.innerText = isTyping ? `» ${peerUsername} node status: Writing stream data...` : "";
});

socket.on('peer-disconnected', () => {
    statusBadge.innerText = `[PEER LOST - DISCONNECTED]`;
    statusBadge.style.color = "var(--alert-red)";
    messageInput.setAttribute('disabled', true);
    sendBtn.setAttribute('disabled', true);
    appendSystemMessage(`⚠️ Alert: User [${peerUsername}] dropped connection. Session broken.`);
});

socket.on('room-full', (msg) => { authErr.innerText = msg; });
socket.on('error-msg', (msg) => { alert(msg); });

// UI Cleanup Mechanics
clearBtn.addEventListener('click', () => { chatOutput.innerHTML = ''; });

function appendSystemMessage(text) {
    const row = document.createElement('div');
    row.className = "msg-row system";
    row.innerHTML = `<div class="msg-box">${text}</div>`;
    chatOutput.appendChild(row);
    chatOutput.scrollTop = chatOutput.scrollHeight;
}

function appendChatMessage(sender, text, originClass) {
    const row = document.createElement('div');
    row.className = `msg-row ${originClass}`;
    const timestamp = new Date().toLocaleTimeString();
    
    row.innerHTML = `
        <div class="msg-box">${text}</div>
        <div class="msg-meta">[${sender}] [${timestamp}]</div>
    `;
    chatOutput.appendChild(row);
    chatOutput.scrollTop = chatOutput.scrollHeight; // Auto-scroll
}
