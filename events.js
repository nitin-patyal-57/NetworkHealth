const EventEmitter = require('events');

const bus = new EventEmitter();
bus.setMaxListeners(100);

const sseClients = new Set();

function addClient(res) {
  sseClients.add(res);
  res.on('close', () => {
    sseClients.delete(res);
  });
}

function broadcast(eventName, payload) {
  const data = JSON.stringify({ ...payload, timestamp: new Date().toISOString() });
  bus.emit(eventName, payload);
  for (const res of sseClients) {
    try {
      res.write(`event: ${eventName}\n`);
      res.write(`data: ${data}\n\n`);
    } catch {
      sseClients.delete(res);
    }
  }
}

module.exports = { bus, addClient, broadcast };
