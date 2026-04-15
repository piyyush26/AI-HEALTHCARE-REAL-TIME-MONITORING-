'use strict';

const mongoose = require('mongoose');

const MONGO_URI = 'mongodb://127.0.0.1:27017/healthcareDB';

async function connectDB() {
  mongoose.set('strictQuery', true);

  await mongoose.connect(MONGO_URI, {
    serverSelectionTimeoutMS: 5000,
  });

  return mongoose.connection;
}

module.exports = { connectDB, mongoose, MONGO_URI };
