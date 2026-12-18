const net = require('net');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const readline = require('readline');
const c = require('./common');

const HOST = process.env.HOST || '127.0.0.1';
const PORT = Number(process.env.PORT || 4433);
const log = (...a) => console.log('[CLIENT]', ...a);

const state = { stage: 'hello' };
const socket = net.connect(PORT, HOST, () => {
    log('Підключено до', HOST + ':' + PORT);
    state.clientRandom = c.randomHello();
    c.send(socket, { type: 'client_hello', random: state.clientRandom });
    log('1. Надіслано client hello, random =', c.short(state.clientRandom));
});

c.onMessages(socket, (msg) => {
    try {
        handle(msg);
    } catch (e) {
        log('Помилка:', e.message);
        socket.destroy();
    }
});

function handle(msg) {
    switch (msg.type) {
        case 'server_hello': {
            state.serverRandom = msg.random;
            log('2. Отримано server hello, random =', c.short(msg.random));
            log('   Отримано публічний ключ сервера (RSA-2048)');
            log('3. Перевірку сертифіката в ЦС пропущено (базовий варіант)');
            const premaster = crypto.randomBytes(48);
            const encrypted = crypto.publicEncrypt(
                { key: msg.publicKey, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' },
                premaster
            ).toString('base64');
            c.send(socket, { type: 'premaster', data: encrypted });
            log('4. Згенеровано premaster =', c.short(premaster.toString('hex')));
            log('   Надіслано premaster, зашифрований RSA-OAEP:', c.short(encrypted, 40));
            state.keys = c.deriveSessionKeys(state.clientRandom, state.serverRandom, premaster);
            state.transcript = [state.clientRandom, state.serverRandom, encrypted];
            log('5. Згенеровано ключ сеансу AES-256 =', c.short(state.keys.encKey.toString('hex')));
            const ready = JSON.stringify({ text: 'готовий', hash: c.transcriptHash(state.keys.macKey, ['client', ...state.transcript]) });
            c.send(socket, { type: 'ready', payload: c.encrypt(state.keys.encKey, ready) });
            log('6. Надіслано "готовий", зашифрований ключем сеансу');
            break;
        }
        case 'ready': {
            const ready = JSON.parse(c.decrypt(state.keys.encKey, msg.payload).toString('utf8'));
            const expected = c.transcriptHash(state.keys.macKey, ['server', ...state.transcript]);
            if (ready.text !== 'готовий' || ready.hash !== expected) throw new Error('Невірне повідомлення "готовий" сервера');
            log('6. Розшифровано "готовий" сервера, хеш рукостискання збігається');
            state.stage = 'secure';
            log('7. Рукостискання завершено. Захищений канал встановлено.');
            log('   Команди: текст – повідомлення серверу, /file <шлях> – надіслати файл');
            startConsole();
            break;
        }
        case 'data': {
            log('Отримано зашифрований пакет:', c.short(msg.payload.data, 40));
            const body = JSON.parse(c.decrypt(state.keys.encKey, msg.payload).toString('utf8'));
            if (body.kind === 'chat') {
                log('Повідомлення сервера:', body.text);
            } else if (body.kind === 'file') {
                const content = Buffer.from(body.content, 'base64');
                const out = path.join(__dirname, 'received_' + path.basename(body.name));
                fs.writeFileSync(out, content);
                log(`Отримано файл ${body.name} (${content.length} байт), збережено як ${path.basename(out)}`);
            }
            break;
        }
        default:
            throw new Error('Невідомий тип повідомлення ' + msg.type);
    }
}

function sendBody(body) {
    c.send(socket, { type: 'data', payload: c.encrypt(state.keys.encKey, JSON.stringify(body)) });
}

function startConsole() {
    const rl = readline.createInterface({ input: process.stdin });
    rl.on('line', (line) => {
        line = line.trim();
        if (!line) return;
        if (line === '/quit') return socket.end();
        if (line.startsWith('/file ')) {
            const file = line.slice(6).trim();
            const content = fs.readFileSync(file);
            sendBody({ kind: 'file', name: path.basename(file), content: content.toString('base64') });
            log(`Надіслано файл ${path.basename(file)} (${content.length} байт) по захищеному каналу`);
        } else {
            sendBody({ kind: 'chat', text: line });
            log('Надіслано повідомлення:', line);
        }
    });
}

socket.on('close', () => { log('З’єднання закрито'); process.exit(0); });
socket.on('error', (e) => log('Помилка з’єднання:', e.message));
