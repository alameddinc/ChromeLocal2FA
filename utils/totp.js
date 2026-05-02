// TOTP generation wrapper using otpauth library

export function generateTOTP(account) {
  const totp = new OTPAuth.TOTP({
    issuer: account.issuer || "",
    label: account.label || "",
    algorithm: account.algorithm || "SHA1",
    digits: account.digits || 6,
    period: account.period || 30,
    secret: account.secret,
  });
  return totp.generate();
}

export function getRemainingSeconds(period = 30) {
  const now = Math.floor(Date.now() / 1000);
  return period - (now % period);
}
