const net = require('net');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const readline = require('readline');
const c = require('./common');

const PORT = Number(process.env.PORT || 4433);
const log = (...a) => console.log('[SERVER]', ...a);

const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const publicPem = publicKey.export({ type: 'spki', format: 'pem' });
log('Згенеровано пару ключів RSA-2048');

const server = net.createServer((socket) => {
    log('Нове підключення:', socket.remoteAddress + ':' + socket.remotePort);
    const state = { stage: 'hello' };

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
            case 'client_hello': {
                state.clientRandom = msg.random;
                log('1. Отримано client hello, random =', c.short(msg.random));
                state.serverRandom = c.randomHello();
                c.send(socket, { type: 'server_hello', random: state.serverRandom, publicKey: publicPem });
                log('2. Надіслано server hello, random =', c.short(state.serverRandom), '+ публічний ключ RSA');
                break;
            }
            case 'premaster': {
                const premaster = crypto.privateDecrypt(
                    { key: privateKey, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' },
                    Buffer.from(msg.data, 'base64')
                );
                log('4. Отримано зашифрований premaster (' + msg.data.length + ' символів base64)');
                log('   Розшифровано premaster =', c.short(premaster.toString('hex')));
                state.keys = c.deriveSessionKeys(state.clientRandom, state.serverRandom, premaster);
                state.transcript = [state.clientRandom, state.serverRandom, msg.data];
                log('5. Згенеровано ключ сеансу AES-256 =', c.short(state.keys.encKey.toString('hex')));
                break;
            }
            case 'ready': {
                const text = c.decrypt(state.keys.encKey, msg.payload).toString('utf8');
                const ready = JSON.parse(text);
                const expected = c.transcriptHash(state.keys.macKey, ['client', ...state.transcript]);
                if (ready.text !== 'готовий' || ready.hash !== expected) throw new Error('Невірне повідомлення "готовий" клієнта');
                log('6. Розшифровано "готовий" клієнта, хеш рукостискання збігається');
                const serverReady = JSON.stringify({ text: 'готовий', hash: c.transcriptHash(state.keys.macKey, ['server', ...state.transcript]) });
                c.send(socket, { type: 'ready', payload: c.encrypt(state.keys.encKey, serverReady) });
                log('6. Надіслано "готовий" сервера, зашифрований ключем сеансу');
                state.stage = 'secure';
                log('7. Рукостискання завершено. Захищений канал встановлено.');
                log('   Команди: текст – повідомлення клієнту, /file <шлях> – надіслати файл');
                activeSocket = { socket, state };
                break;
            }
            case 'data': {
                if (state.stage !== 'secure') throw new Error('Дані до завершення рукостискання');
                log('Отримано зашифрований пакет:', c.short(msg.payload.data, 40));
                const body = JSON.parse(c.decrypt(state.keys.encKey, msg.payload).toString('utf8'));
                if (body.kind === 'chat') {
                    log('Повідомлення клієнта:', body.text);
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

    socket.on('close', () => log('Клієнт відключився'));
    socket.on('error', () => {});
});

let activeSocket = null;
sendFromConsole((body) => {
    if (!activeSocket) return log('Немає захищеного з’єднання');
    c.send(activeSocket.socket, { type: 'data', payload: c.encrypt(activeSocket.state.keys.encKey, JSON.stringify(body)) });
}, log);

server.listen(PORT, () => log('Сервер слухає порт', PORT));

function sendFromConsole(sendBody, logger) {
    const rl = readline.createInterface({ input: process.stdin });
    rl.on('line', (line) => {
        line = line.trim();
        if (!line) return;
        if (line.startsWith('/file ')) {
            const file = line.slice(6).trim();
            const content = fs.readFileSync(file);
            sendBody({ kind: 'file', name: path.basename(file), content: content.toString('base64') });
            logger(`Надіслано файл ${path.basename(file)} (${content.length} байт) по захищеному каналу`);
        } else {
            sendBody({ kind: 'chat', text: line });
            logger('Надіслано повідомлення:', line);
        }
    });
}
