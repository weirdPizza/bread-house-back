require('dotenv').config();
const express = require('express');
const cors = require('cors');
const path = require('path');
const db = require('./db');

const userRouter = require('./routes/user');
const feedRouter = require('./routes/feed');

const app = express();
app.use(cors());
app.use(express.json());

app.use('/uploads', express.static(path.join(__dirname, 'uploads')));

app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, '.'));

async function startServer() {
  await db.init();
  let connection = await db.getConnection();
  userRouter.setConnection(connection);
  feedRouter.setConnection(connection);

  app.use('/user', userRouter);
  app.use('/feed', feedRouter);

  app.listen(3000, () => {
    console.log('Server is running on port 3000');
  });
}

startServer();