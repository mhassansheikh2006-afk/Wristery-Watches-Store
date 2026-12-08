"use strict";

const fs = require("node:fs");
const http = require("node:http");
const path = require("node:path");
const crypto = require("node:crypto");

const ROOT = __dirname;
const SITE_ROOT = path.join(ROOT, "Wristery Websites E project");
const ACCOUNTS_FILE = path.join(ROOT, "data", "accounts.json");
const PORT = Number(process.env.PORT) || 3000;
const SESSION_LIFETIME_MS = 8 * 60 * 60 * 1000;
const MAX_BODY_BYTES = 16 * 1024;
const SESSION_COOKIE = "wristery_session";
const STATIC_DIRECTORIES = new Map([
    ["html", path.join(SITE_ROOT, "HTML")],
    ["css", path.join(SITE_ROOT, "CSS")],
    ["image", path.join(SITE_ROOT, "Image")],
    ["video", path.join(SITE_ROOT, "Video")],
    ["js", path.join(SITE_ROOT, "JS")]
]);
const CONTENT_TYPES = {
    ".css": "text/css; charset=utf-8",
    ".html": "text/html; charset=utf-8",
    ".jpeg": "image/jpeg",
    ".jpg": "image/jpeg",
    ".js": "text/javascript; charset=utf-8",
    ".mp4": "video/mp4",
    ".png": "image/png",
    ".svg": "image/svg+xml",
    ".webp": "image/webp"
};

function sendJson(response, status, value, headers) {
    const body = JSON.stringify(value);
    response.writeHead(status, Object.assign({
        "Cache-Control": "no-store",
        "Content-Length": Buffer.byteLength(body),
        "Content-Type": "application/json; charset=utf-8",
        "X-Content-Type-Options": "nosniff"
    }, headers));
    response.end(body);
}

function readJsonBody(request) {
    return new Promise((resolve, reject) => {
        if (!String(request.headers["content-type"] || "").toLowerCase().startsWith("application/json")) {
            reject(Object.assign(new Error("Send the request as JSON."), { status: 415 }));
            request.resume();
            return;
        }

        const chunks = [];
        let size = 0;
        let settled = false;

        request.on("data", (chunk) => {
            size += chunk.length;
            if (size > MAX_BODY_BYTES) {
                settled = true;
                reject(Object.assign(new Error("Request is too large."), { status: 413 }));
                request.resume();
                return;
            }
            chunks.push(chunk);
        });

        request.on("end", () => {
            if (settled) return;
            try {
                const body = JSON.parse(Buffer.concat(chunks).toString("utf8"));
                if (!body || typeof body !== "object" || Array.isArray(body)) {
                    throw new Error("Request body must be an object.");
                }
                resolve(body);
            } catch (error) {
                reject(Object.assign(new Error("Request body must be valid JSON."), { status: 400 }));
            }
        });

        request.on("error", (error) => {
            if (!settled) reject(error);
        });
    });
}

function normalizeEmail(value) {
    if (typeof value !== "string") return "";
    const email = value.trim().toLowerCase();
    if (email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return "";
    return email;
}

function readAccounts() {
    try {
        const accounts = JSON.parse(fs.readFileSync(ACCOUNTS_FILE, "utf8"));
        if (!Array.isArray(accounts)) {
            throw new Error("The accounts file must contain a JSON array.");
        }
        return accounts;
    } catch (error) {
        if (error.code === "ENOENT") return [];
        throw error;
    }
}

function writeAccounts(accounts) {
    fs.mkdirSync(path.dirname(ACCOUNTS_FILE), { recursive: true });
    const temporaryFile = ACCOUNTS_FILE + ".tmp";
    fs.writeFileSync(temporaryFile, JSON.stringify(accounts, null, 2), { mode: 0o600 });
    fs.renameSync(temporaryFile, ACCOUNTS_FILE);
}

function getCookie(request, name) {
    const cookieHeader = request.headers.cookie || "";
    for (const part of cookieHeader.split(";")) {
        const separator = part.indexOf("=");
        if (separator < 0) continue;
        if (part.slice(0, separator).trim() === name) {
            return part.slice(separator + 1).trim();
        }
    }
    return "";
}

function resolveStaticFile(urlPath) {
    const decodedPath = decodeURIComponent(urlPath);
    const segments = decodedPath.split("/").filter(Boolean);
    if (segments.length === 0) {
        return path.join(STATIC_DIRECTORIES.get("html"), "Index.html");
    }

    const baseDirectory = STATIC_DIRECTORIES.get(segments.shift().toLowerCase());
    if (!baseDirectory || segments.some((segment) => segment === "." || segment === ".." || /[\\/]/.test(segment))) {
        return null;
    }

    let currentPath = baseDirectory;
    for (const segment of segments) {
        let entries;
        try {
            entries = fs.readdirSync(currentPath);
        } catch (error) {
            return null;
        }
        const match = entries.find((entry) => entry.toLowerCase() === segment.toLowerCase());
        if (!match) return null;
        currentPath = path.join(currentPath, match);
    }

    return currentPath;
}

function createServer() {
    const sessions = new Map();

    const server = http.createServer(async (request, response) => {
        let requestUrl;
        try {
            requestUrl = new URL(request.url, "http://127.0.0.1");
        } catch (error) {
            response.writeHead(400).end();
            return;
        }

        if (requestUrl.pathname.startsWith("/api/")) {
            response.setHeader("X-Content-Type-Options", "nosniff");
            const origin = request.headers.origin;
            if (origin && new URL(origin).host !== request.headers.host) {
                sendJson(response, 403, { error: "Cross-site requests are not allowed." });
                return;
            }

            const sessionToken = getCookie(request, SESSION_COOKIE);
            const session = sessions.get(sessionToken);
            if (session && session.expiresAt <= Date.now()) {
                sessions.delete(sessionToken);
            }
            const activeSession = session && session.expiresAt > Date.now() ? session : null;

            try {
                if (request.method === "GET" && requestUrl.pathname === "/api/auth/session") {
                    if (!activeSession) {
                        sendJson(response, 401, { error: "Please sign in to continue." });
                        return;
                    }
                    const account = readAccounts().find((item) => item.id === activeSession.accountId);
                    if (!account) {
                        sessions.delete(sessionToken);
                        sendJson(response, 401, { error: "Please sign in to continue." });
                        return;
                    }
                    sendJson(response, 200, {
                        user: { name: account.name, email: account.email }
                    });
                    return;
                }

                if (request.method === "POST" && requestUrl.pathname === "/api/auth/register") {
                    const body = await readJsonBody(request);
                    const name = typeof body.name === "string" ? body.name.trim() : "";
                    const email = normalizeEmail(body.email);
                    const password = typeof body.password === "string" ? body.password : "";

                    if (name.length < 2 || name.length > 100) {
                        sendJson(response, 400, { error: "Enter a name between 2 and 100 characters." });
                        return;
                    }
                    if (!email) {
                        sendJson(response, 400, { error: "Enter a valid email address." });
                        return;
                    }
                    if (password.length < 8 || password.length > 128) {
                        sendJson(response, 400, { error: "Password must be between 8 and 128 characters." });
                        return;
                    }

                    const accounts = readAccounts();
                    if (accounts.some((account) => account.email === email)) {
                        sendJson(response, 409, {
                            code: "EMAIL_EXISTS",
                            error: "An account with this email already exists. Please sign in."
                        });
                        return;
                    }

                    const salt = crypto.randomBytes(16);
                    const passwordHash = crypto.scryptSync(password, salt, 64);
                    const account = {
                        id: crypto.randomBytes(16).toString("hex"),
                        name: name,
                        email: email,
                        salt: salt.toString("base64"),
                        passwordHash: passwordHash.toString("base64"),
                        createdAt: new Date().toISOString()
                    };
                    accounts.push(account);
                    writeAccounts(accounts);

                    sendJson(response, 201, { message: "Account created. Please sign in to continue." });
                    return;
                }

                if (request.method === "POST" && requestUrl.pathname === "/api/auth/login") {
                    const body = await readJsonBody(request);
                    const email = normalizeEmail(body.email);
                    const password = typeof body.password === "string" ? body.password : "";
                    const account = email ? readAccounts().find((item) => item.email === email) : null;

                    if (!account || password.length > 128) {
                        sendJson(response, 401, { error: "Email or password is incorrect." });
                        return;
                    }

                    const salt = Buffer.from(account.salt, "base64");
                    const storedHash = Buffer.from(account.passwordHash, "base64");
                    const suppliedHash = crypto.scryptSync(password, salt, storedHash.length);
                    if (!crypto.timingSafeEqual(storedHash, suppliedHash)) {
                        sendJson(response, 401, { error: "Email or password is incorrect." });
                        return;
                    }

                    const token = crypto.randomBytes(32).toString("hex");
                    sessions.set(token, {
                        accountId: account.id,
                        expiresAt: Date.now() + SESSION_LIFETIME_MS
                    });
                    const secureCookie = process.env.NODE_ENV === "production" ? "; Secure" : "";
                    sendJson(response, 200, {
                        user: { name: account.name, email: account.email }
                    }, {
                        "Set-Cookie": SESSION_COOKIE + "=" + token + "; HttpOnly; Path=/; SameSite=Lax" + secureCookie
                    });
                    return;
                }

                if (request.method === "POST" && requestUrl.pathname === "/api/auth/logout") {
                    if (sessionToken) sessions.delete(sessionToken);
                    sendJson(response, 200, { message: "You have signed out." }, {
                        "Set-Cookie": SESSION_COOKIE + "=; HttpOnly; Path=/; SameSite=Lax; Max-Age=0"
                    });
                    return;
                }

                sendJson(response, 404, { error: "API endpoint not found." });
            } catch (error) {
                if (error.status) {
                    sendJson(response, error.status, { error: error.message });
                    return;
                }
                console.error("Authentication request failed:", error);
                sendJson(response, 500, { error: "The request could not be completed. Please try again." });
            }
            return;
        }

        if (request.method !== "GET" && request.method !== "HEAD") {
            response.writeHead(405, { Allow: "GET, HEAD" }).end();
            return;
        }

        let filePath;
        try {
            filePath = resolveStaticFile(requestUrl.pathname);
        } catch (error) {
            response.writeHead(400).end("Bad request");
            return;
        }

        if (!filePath) {
            response.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" }).end("Not found");
            return;
        }

        fs.stat(filePath, (error, stats) => {
            if (error || !stats.isFile()) {
                response.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" }).end("Not found");
                return;
            }
            response.writeHead(200, {
                "Content-Length": stats.size,
                "Content-Type": CONTENT_TYPES[path.extname(filePath).toLowerCase()] || "application/octet-stream",
                "X-Content-Type-Options": "nosniff"
            });
            if (request.method === "HEAD") {
                response.end();
                return;
            }
            fs.createReadStream(filePath).pipe(response);
        });
    });

    return server;
}

if (require.main === module) {
    const server = createServer();
    server.listen(PORT, "127.0.0.1", () => {
        console.log("WRISTERY is running at http://127.0.0.1:" + PORT);
        console.log("Press Ctrl+C to stop the server.");
    });
}

module.exports = { createServer };
