'use strict';
const config = require('../config');

let instance;

function getStorage() {
  if (instance) return instance;
  if (config.storage.driver === 's3') {
    const S3Storage = require('./s3');
    instance = new S3Storage(config.storage.s3);
  } else {
    const LocalStorage = require('./local');
    instance = new LocalStorage(config.storage.localDir);
  }
  return instance;
}

/** Test hook. */
function setStorage(s) {
  instance = s;
}

module.exports = { getStorage, setStorage };
