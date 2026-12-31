const crypto = require('crypto');
const express = require('express');
const router = express.Router();
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const nodemailer = require('nodemailer');
require('dotenv').config();

let connection;
router.setConnection = (conn) => {
  connection = conn;
};

// email -> { code, expiresAt, attempts, verified }
const emailOtpStore = new Map();

const mailTransport = nodemailer.createTransport({
  pool: true,
  maxConnections: 1,
  service: 'naver',
  host: 'smtp.naver.com',
  port: 587,
  secure: false,
  requireTLS: true,
  auth: {
    user: process.env.MAIL_USER,
    pass: process.env.MAIL_PASS,
  },
  tls: {
    rejectUnauthorized: false,
  },
});

// 1) 이메일 인증코드 발송: POST /user/email/send
router.post('/email/send', async (req, res) => {
  const email = String(req.body.email || '').trim().toLowerCase();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    return res.status(400).json({
      success: false,
      message: '올바른 이메일 형식이 아닙니다.',
    });
  }

  const code = String(crypto.randomInt(100000, 1000000));
  emailOtpStore.set(email, {
    code,
    expiresAt: Date.now() + 5 * 60 * 1000,
    attempts: 0,
    verified: false,
  });

  try {
    await mailTransport.sendMail({
      from: `"빵하우스" <${process.env.MAIL_USER}>`,
      to: email,
      subject: '[빵하우스] 회원가입 이메일 인증코드',
      text: `인증코드는 ${code} 입니다. 5분 이내에 입력해 주세요.`,
      html: `<p>인증코드는 <span>${code}</span> 입니다. 5분 이내에 입력해 주세요.</p>`,
    });

    return res.json({
      success: true,
      message: '인증코드를 발송했습니다.',
    });
  } catch (err) {
    console.error('메일 발송 오류:', err);
    return res.status(500).json({
      success: false,
      message: '이메일 발송에 실패했습니다.',
    });
  }
});

// 2) 이메일 인증코드 검증: POST /user/email/verify
router.post('/email/verify', (req, res) => {
  const email = String(req.body.email || '').trim().toLowerCase();
  const code = String(req.body.code || '').trim();
  const record = emailOtpStore.get(email);

  if (!record || Date.now() > record.expiresAt) {
    emailOtpStore.delete(email);
    return res.status(400).json({
      success: false,
      message: '인증코드가 만료되었습니다.',
    });
  }

  if (record.attempts >= 5) {
    return res.status(429).json({
      success: false,
      message: '인증 시도 횟수를 초과했습니다.',
    });
  }

  record.attempts += 1;
  if (record.code !== code) {
    return res.status(400).json({
      success: false,
      message: '인증코드가 일치하지 않습니다.',
    });
  }

  record.verified = true;
  return res.json({
    success: true,
    message: '이메일 인증이 완료되었습니다.',
  });
});

// 3) 회원가입: POST /user/join
router.post('/join', async (req, res) => {
  const { userId, pwd, nickname, email, birth, intro } = req.body;
  const normalizedEmail = String(email || '').trim().toLowerCase();
  const record = emailOtpStore.get(normalizedEmail);

  if (!record || !record.verified) {
    return res.status(400).json({
      success: false,
      message: '이메일 인증을 먼저 완료해 주세요.',
    });
  }

  const hashPwd = await bcrypt.hash(pwd, Number(process.env.HASH_ROUND) || 10);

  try {
    await connection.execute(
      `INSERT INTO TBL_USER2 (
        USER_ID, PWD, NICKNAME, EMAIL, BIRTH, INTRO, CDATETIME, UDATETIME
      ) VALUES (
        :userId, :hashPwd, :nickname, :email, TO_DATE(:birth, 'YYYY-MM-DD'), :intro, SYSDATE, SYSDATE
      )`,
      {
        userId: String(userId).trim(),
        hashPwd,
        nickname: String(nickname).trim(),
        email: normalizedEmail,
        birth: birth || null,
        intro: intro || null,
      },
      { autoCommit: true }
    );

    emailOtpStore.delete(normalizedEmail);

    return res.json({
      success: true,
      message: '회원가입이 완료되었습니다.\n로그인해 주세요.',
    });
  } catch (error) {
    console.error('에러 발생!', error);
    return res.status(500).json({
      success: false,
      message: '서버 오류로 인해 회원가입에 실패하였습니다. 나중에 다시 시도해주세요.',
    });
  }
});

// 4) 로그인: POST /user/login
router.post('/login', async (req, res) => {
  const { userId, pwd } = req.body;
  try {
    const result = await connection.execute(
      `SELECT USER_ID, PWD, NICKNAME, EMAIL FROM TBL_USER2 WHERE USER_ID = :userId`,
      { userId }
    );

    const columnNames = result.metaData.map((column) => column.name);
    const rows = result.rows.map((row) => {
      const obj = {};
      columnNames.forEach((columnName, index) => {
        obj[columnName] = row[index];
      });
      return obj;
    });

    if (rows.length === 0) {
      return res.json({ success: false, message: '없는 아이디 입니다.' });
    }

    const user = rows[0];
    const match = await bcrypt.compare(pwd, user.PWD);
    if (!match) {
      return res.json({ success: false, message: '비밀번호를 확인해주세요.' });
    }

    const token = jwt.sign(
      { userId: user.USER_ID, nickname: user.NICKNAME },
      process.env.JWT_KEY,
      { expiresIn: '1h' }
    );

    return res.json({
      success: true,
      message: '로그인 성공!',
      token,
    });
  } catch (error) {
    console.error('Error executing query', error);
    return res.status(500).json({ success: false });
  }
});

// 5) 아이디 중복확인: GET /user/check
router.get('/check', async (req, res) => {
  const { userId } = req.query;

  try {
    const result = await connection.execute(
      `SELECT USER_ID FROM TBL_USER2 WHERE USER_ID = :userId`,
      { userId }
    );

    const isTaken = result.rows.length > 0;
    return res.json({
      checkResult: isTaken,
      result: !isTaken,
      message: isTaken ? '이미 사용중인 아이디 입니다.' : '사용 가능한 아이디 입니다.',
    });
  } catch (error) {
    console.error('Error executing query', error);
    return res.status(500).send('Error executing query');
  }
});

// 6) 회원 정보 조회: GET /user/:userId
router.get('/:userId', async (req, res) => {
  const { userId } = req.params;
  try {
    const query = `
      SELECT U.USER_ID, U.NICKNAME, U.EMAIL, U.BIRTH, U.INTRO, NVL(T.CNT, 0) CNT
      FROM TBL_USER2 U
      LEFT JOIN (
        SELECT USERID, COUNT(*) CNT
        FROM TBL_FEED   
        GROUP BY USERID
      ) T ON U.USER_ID = T.USERID
      WHERE U.USER_ID = :userId
    `;
    const result = await connection.execute(query, { userId });

    const columnNames = result.metaData.map((column) => column.name);
    const rows = result.rows.map((row) => {
      const obj = {};
      columnNames.forEach((columnName, index) => {
        obj[columnName] = row[index];
      });
      return obj;
    });

    if (rows.length < 1) {
      return res.json({ info: null, success: false });
    }

    return res.json({
      info: rows[0],
      success: true,
    });
  } catch (error) {
    console.error('에러 발생!', error);
    return res.status(500).json({
      success: false,
      message: '서버 오류로 인해 정보를 불러오는데 실패했습니다. 나중에 다시 시도해주세요.',
    });
  }
});

module.exports = router;