'use strict';
const mongoose = require('mongoose');
const config = require('./config');
const { buildApp } = require('./app');
require('./models');

async function main() {
  await mongoose.connect(config.mongoUri, { serverSelectionTimeoutMS: 8000 });
  await mongoose.syncIndexes();
  const app = buildApp();
  const server = app.listen(config.port, () => {
    console.log(`SecureVault API listening on :${config.port} (storage=${config.storage.driver})`);
  });
  // Large uploads: don't let Node kill long-lived chunk streams.
  server.requestTimeout = 0;
  server.headersTimeout = 65_000;
  const stop = () => server.close(() => mongoose.disconnect().finally(() => process.exit(0)));
  process.on('SIGINT', stop);
  process.on('SIGTERM', stop);
}

main().catch((e) => {
  console.error('Fatal startup error:', e);
  process.exit(1);
});
