// 0600 local test-account credential vault.
// Keeps real test-account credentials outside Git/Docker images and redacts secrets in logs.

import { randomUUID } from "node:crypto";
import fs from "node:fs";
import path from "node:path";

const SECRET_RE = /(Bearer\s+[A-Za-z0-9._~+/=-]{8,}|sk-[A-Za-z0-9_-]{12,}|(["']?(?:password|passwd|token|secret|otp|api_key)["']?\s*[=:]\s*")((?:\\.|[^"\\])+)|(["']?(?:password|passwd|token|secret|otp|api_key)["']?\s*[=:]\s*')((?:\\.|[^'\\])+)|(["']?(?:password|passwd|token|secret|otp|api_key)["']?\s*[=:]\s*)(?:Bearer\s+[A-Za-z0-9._~+/=-]+|[^\s"',;}]+))/gi;

export function redactSecrets(input) {
  return String(input ?? "").replace(SECRET_RE, (m, _g1, dqPrefix, _dqVal, sqPrefix, _sqVal, rawPrefix) => {
    const prefix = dqPrefix ?? sqPrefix ?? rawPrefix;
    return prefix ? `${prefix}[REDACTED]` : m.startsWith("Bearer") ? "Bearer [REDACTED]" : "[REDACTED]";
  });
}

export class AccountVault {
  constructor(filePath) {
    this.filePath = path.resolve(filePath);
    this.entries = Object.create(null);
    this.load();
  }

  load() {
    let fd;
    try {
      fd = fs.openSync(
        this.filePath,
        fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | (fs.constants.O_NONBLOCK ?? 0),
      );
    } catch (err) {
      if (err?.code === "ENOENT") {
        this.entries = Object.create(null);
        return this;
      }
      throw new Error(`failed to load vault ${this.filePath}: ${err?.message || err}`);
    }
    try {
      const st = fs.fstatSync(fd);
      if (!st.isFile()) {
        throw new Error(`vault path is not a regular file: ${this.filePath}`);
      }
      if ((st.mode & 0o077) !== 0) {
        try {
          fs.fchmodSync(fd, 0o600);
        } catch (err) {
          throw new Error(`could not restrict vault permissions: ${err.message}`, { cause: err });
        }
      }
      const parsed = JSON.parse(fs.readFileSync(fd, "utf8"));
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        throw new Error("vault root must be a JSON object");
      }
      this.entries = Object.assign(Object.create(null), parsed);
    } catch (err) {
      throw new Error(`failed to load vault ${this.filePath}: ${err?.message || err}`);
    } finally {
      fs.closeSync(fd);
    }
    return this;
  }

  _withLock(fn) {
    fs.mkdirSync(path.dirname(this.filePath), { recursive: true, mode: 0o700 });
    const lockPath = `${this.filePath}.lock`;
    const deadline = Date.now() + 50;
    const sleepBuf = new Int32Array(new SharedArrayBuffer(4));
    let lockFd = -1;
    while (true) {
      try {
        lockFd = fs.openSync(lockPath, "wx", 0o600);
        break;
      } catch (err) {
        if (err?.code !== "EEXIST") throw err;
        if (Date.now() >= deadline) {
          throw new Error(`vault lock busy: ${lockPath}`);
        }
        Atomics.wait(sleepBuf, 0, 0, 5);
      }
    }
    try {
      return fn();
    } finally {
      try { fs.closeSync(lockFd); } catch {}
      try { fs.unlinkSync(lockPath); } catch {}
    }
  }

  save() {
    fs.mkdirSync(path.dirname(this.filePath), { recursive: true, mode: 0o700 });
    const tmp = `${this.filePath}.${randomUUID()}.tmp`;
    const fd = fs.openSync(tmp, "wx", 0o600);
    try {
      try {
        fs.fchmodSync(fd, 0o600);
        fs.writeFileSync(fd, JSON.stringify(this.entries, null, 2) + "\n");
        fs.fsyncSync(fd);
      } finally {
        fs.closeSync(fd);
      }
      fs.renameSync(tmp, this.filePath);
    } catch (err) {
      fs.rmSync(tmp, { force: true });
      throw err;
    }
  }

  set(id, { app = "", username = "", password = "", phone = "", email = "", snapshot = "", notes = "" } = {}) {
    const cleanId = String(id || "").trim();
    if (!/^[a-zA-Z0-9._-]{1,48}$/.test(cleanId)) throw new Error("invalid vault account id");
    return this._withLock(() => {
      this.load();
      this.entries[cleanId] = {
        app: String(app), username: String(username), password: String(password),
        phone: String(phone), email: String(email), snapshot: String(snapshot),
        notes: String(notes), updated_at: new Date().toISOString(),
      };
      this.save();
      return this.summary(cleanId);
    });
  }

  get(id) {
    return Object.hasOwn(this.entries, id) ? { ...this.entries[id] } : null;
  }

  delete(id) {
    return this._withLock(() => {
      this.load();
      const ok = Object.hasOwn(this.entries, id);
      if (ok) { delete this.entries[id]; this.save(); }
      return ok;
    });
  }

  summary(id) {
    const e = this.get(id);
    if (!e) return null;
    return {
      id,
      app: e.app,
      username: e.username,
      phone: e.phone ? `${e.phone.slice(0, 3)}****${e.phone.slice(-2)}` : "",
      email: e.email,
      has_password: Boolean(e.password),
      snapshot: e.snapshot,
      updated_at: e.updated_at,
    };
  }

  list() {
    return Object.keys(this.entries).sort().map((id) => this.summary(id));
  }
}
