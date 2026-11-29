require('dotenv').config();
const nodemailer = require('nodemailer');

const transporter = nodemailer.createTransport({
  service: 'gmail',
  auth: { user: process.env.EMAIL_USER, pass: process.env.EMAIL_PASS },
});

async function sendOtpEmail(to, name, otp, purpose = 'verify') {
  const subject = purpose === 'reset'
    ? 'Reset your Skills Pulse password'
    : 'Your Skills Pulse verification code';
  const reason = purpose === 'reset' ? 'to reset your password' : 'to verify your email';
  await transporter.sendMail({
    from: `"Skills Pulse" <${process.env.EMAIL_USER}>`,
    to,
    subject,
    text: `Hi ${name}, your OTP ${reason} is ${otp}. It expires in ${process.env.OTP_EXPIRY_MINUTES || 5} minutes.`,
  });
}

module.exports = { sendOtpEmail };