import nodemailer from "nodemailer";

const service = process.env.MAIL_SERVICE || "naver";

export const smtpTransport =
  service === "gmail"
    ? nodemailer.createTransport({
        service: "gmail",
        auth: {
          user: process.env.MAIL_USER,
          pass: process.env.MAIL_PASS,
        },
      })
    : nodemailer.createTransport({
        pool: true,
        maxConnections: 1,
        service: "naver",
        host: "smtp.naver.com",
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