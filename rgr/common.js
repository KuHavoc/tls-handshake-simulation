const crypto = require('crypto');

function send(socket, msg) {
    socket.write(JSON.stringify(msg) + '\n');
}

function onMessages(socket, handler) {
    let buffer = '';
    socket.on('data', (chunk) => {
        buffer += chunk.toString('utf8');
        let idx;
        while ((idx = buffer.indexOf('\n')) >= 0) {
            const line = buffer.slice(0, idx);
            buffer = buffer.slice(idx + 1);
            if (line.trim()) handler(JSON.parse(line));
        }
    });
}

const randomHello = () => crypto.randomBytes(32).toString('hex');

function deriveSessionKeys(clientRandom, serverRandom, premaster) {
    const salt = Buffer.from(clientRandom + serverRandom, 'hex');
    const material = Buffer.from(crypto.hkdfSync('sha256', premaster, salt, 'tls-sim master secret', 64));
    return { encKey: material.subarray(0, 32), macKey: material.subarray(32, 64) };
}

function encrypt(key, plaintext) {
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
    const data = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    return { iv: iv.toString('base64'), data: data.toString('base64'), tag: cipher.getAuthTag().toString('base64') };
}

function decrypt(key, payload) {
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(payload.iv, 'base64'));
    decipher.setAuthTag(Buffer.from(payload.tag, 'base64'));
    return Buffer.concat([decipher.update(Buffer.from(payload.data, 'base64')), decipher.final()]);
}

function transcriptHash(macKey, parts) {
    return crypto.createHmac('sha256', macKey).update(parts.join('|')).digest('hex');
}

const short = (s, n = 24) => (s.length > n ? s.slice(0, n) + '…' : s);

module.exports = { send, onMessages, randomHello, deriveSessionKeys, encrypt, decrypt, transcriptHash, short };
