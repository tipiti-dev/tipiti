function tipitiSetCookie(name, value, path) {
  // Only harmless answers to consent questions.
  const allowed = ["true", "false", "yes", "no", "y", "n", "ok", "on", "off", "accept", "reject", "accepted", "rejected", "necessary", "dismiss", "hide"];
  const isSafe = allowed.includes(value?.toLowerCase()) || /^\d{1,5}$/.test(value ?? "");
  if (!isSafe || !/^[\w.-]+$/.test(name ?? "")) return;
  if (document.cookie.split(/;\s*/).includes(`${name}=${value}`)) return;
  document.cookie = `${name}=${value}; path=${path === "none" ? "" : "/"}; max-age=31536000; samesite=lax`;
}
