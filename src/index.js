import { Client } from "pg";
import * as XLSX from "xlsx";

// =====================================================
// CONFIGURATION
// =====================================================

const SESSION_DURATION_HOURS = 8;
const LOGIN_MAX_ATTEMPTS = 5;
const LOGIN_WINDOW_MINUTES = 15;

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization"
};

function json(data, status = 200) {
  return Response.json(data, {
    status,
    headers: {
      ...corsHeaders,
      "Cache-Control": "no-store"
    }
  });
}

// =====================================================
// GENERAL HELPERS
// =====================================================

function normalize(value) {
  return String(value ?? "")
    .trim()
    .toUpperCase()
    .replace(/[^A-Z0-9]/g, "");
}

function normalizeTID(value) {
  if (value === null || value === undefined) return "";
  return String(value).trim();
}

async function queryDatabase(env, sql, params = []) {
  const client = new Client({
    connectionString: env.HYPERDRIVE.connectionString
  });

  try {
    await client.connect();
    return await client.query(sql, params);
  } finally {
    await client.end().catch(() => {});
  }
}

function getClientIP(request) {
  return request.headers.get("CF-Connecting-IP") || "unknown";
}

function getBearerToken(request) {
  const authorization = request.headers.get("Authorization") || "";
  const match = authorization.match(/^Bearer\s+(.+)$/i);
  return match ? match[1].trim() : null;
}

function bytesToHex(bytes) {
  return Array.from(bytes)
    .map(byte => byte.toString(16).padStart(2, "0"))
    .join("");
}

async function sha256(value) {
  const encoded = new TextEncoder().encode(value);
  const digest = await crypto.subtle.digest("SHA-256", encoded);
  return bytesToHex(new Uint8Array(digest));
}

// HMAC untuk verifikasi PIN tanpa menyimpan PIN asli di database
async function createPinDigest(pin, secret) {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );

  const signature = await crypto.subtle.sign(
    "HMAC",
    key,
    new TextEncoder().encode(pin)
  );

  return bytesToHex(new Uint8Array(signature));
}

function constantTimeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") {
    return false;
  }

  let difference = a.length ^ b.length;
  const length = Math.max(a.length, b.length);

  for (let i = 0; i < length; i++) {
    difference |=
      (a.charCodeAt(i) || 0) ^
      (b.charCodeAt(i) || 0);
  }

  return difference === 0;
}

function generateSessionToken() {
  const bytes = crypto.getRandomValues(new Uint8Array(32));

  return bytesToHex(bytes);
}

function parseTimestamp(value, fallback) {
  if (value === null || value === undefined || value === "") {
    return fallback;
  }

  if (value instanceof Date && !isNaN(value.getTime())) {
    return value;
  }

  if (typeof value === "number") {
    const parsed = XLSX.SSF.parse_date_code(value);

    if (!parsed) {
      throw new Error("Format TIMESTAMP Excel tidak valid.");
    }

    return new Date(Date.UTC(
      parsed.y,
      parsed.m - 1,
      parsed.d,
      parsed.H,
      parsed.M,
      Math.floor(parsed.S)
    ));
  }

  const text = String(value).trim();

  const indo = text.match(
    /^(\d{1,2})\/(\d{1,2})\/(\d{4})(?:\s+(\d{1,2}):(\d{2})(?::(\d{2}))?)?$/
  );

  if (indo) {
    const day = Number(indo[1]);
    const month = Number(indo[2]);
    const year = Number(indo[3]);
    const hour = Number(indo[4] || 0);
    const minute = Number(indo[5] || 0);
    const second = Number(indo[6] || 0);

    const date = new Date(Date.UTC(
      year,
      month - 1,
      day,
      hour,
      minute,
      second
    ));

    if (
      date.getUTCFullYear() !== year ||
      date.getUTCMonth() !== month - 1 ||
      date.getUTCDate() !== day ||
      hour > 23 ||
      minute > 59 ||
      second > 59
    ) {
      throw new Error(`TIMESTAMP tidak valid: ${value}`);
    }

    return date;
  }

  const date = new Date(text);

  if (isNaN(date.getTime())) {
    throw new Error(`TIMESTAMP tidak valid: ${value}`);
  }

  return date;
}

// =====================================================
// ADMIN LOGIN
// =====================================================

async function adminLogin(request, env) {
  if (!env.ADMIN_PIN || !env.ADMIN_SESSION_SECRET) {
    return json({
      success: false,
      error: "ADMIN_PIN atau ADMIN_SESSION_SECRET belum dikonfigurasi."
    }, 500);
  }

  if (env.ADMIN_SESSION_SECRET.length < 32) {
    return json({
      success: false,
      error: "ADMIN_SESSION_SECRET minimal 32 karakter."
    }, 500);
  }

  let body;

  try {
    body = await request.json();
  } catch {
    return json({
      success: false,
      error: "Format permintaan login tidak valid."
    }, 400);
  }

  const pin = String(body.pin ?? "");

  if (!/^\d{4,12}$/.test(pin)) {
    return json({
      success: false,
      error: "PIN harus terdiri dari 4 sampai 12 angka."
    }, 400);
  }

  const ip = getClientIP(request);

  try {
    // Hitung percobaan login secara atomik
    const attemptResult = await queryDatabase(
      env,
      `INSERT INTO admin_login_attempts
        (ip_address, attempt_count, window_started_at)
       VALUES ($1, 1, NOW())
       ON CONFLICT (ip_address)
       DO UPDATE SET
         attempt_count = CASE
           WHEN admin_login_attempts.window_started_at
             <= NOW() - INTERVAL '15 minutes'
           THEN 1
           ELSE admin_login_attempts.attempt_count + 1
         END,
         window_started_at = CASE
           WHEN admin_login_attempts.window_started_at
             <= NOW() - INTERVAL '15 minutes'
           THEN NOW()
           ELSE admin_login_attempts.window_started_at
         END,
         blocked_until = CASE
           WHEN admin_login_attempts.window_started_at
             <= NOW() - INTERVAL '15 minutes'
           THEN NULL
           WHEN admin_login_attempts.attempt_count + 1 >= 5
           THEN NOW() + INTERVAL '15 minutes'
           ELSE admin_login_attempts.blocked_until
         END
       RETURNING attempt_count, blocked_until`,
      [ip]
    );

    const attempt = attemptResult.rows[0];

    if (
      attempt.blocked_until &&
      new Date(attempt.blocked_until).getTime() > Date.now()
    ) {
      return json({
        success: false,
        error: "Terlalu banyak percobaan login. Coba lagi setelah 15 menit."
      }, 429);
    }

    const expected = await createPinDigest(
      env.ADMIN_PIN,
      env.ADMIN_SESSION_SECRET
    );

    const received = await createPinDigest(
      pin,
      env.ADMIN_SESSION_SECRET
    );

    if (!constantTimeEqual(expected, received)) {
      return json({
        success: false,
        error: "PIN admin salah.",
        remaining_attempts: Math.max(
          0,
          LOGIN_MAX_ATTEMPTS - Number(attempt.attempt_count)
        )
      }, 401);
    }

    // Login berhasil: hapus penghitung percobaan
    await queryDatabase(
      env,
      `DELETE FROM admin_login_attempts
       WHERE ip_address = $1`,
      [ip]
    );

    // Buat token sesi
    const token = generateSessionToken();
    const tokenHash = await sha256(token);

    const session = await queryDatabase(
      env,
      `INSERT INTO admin_sessions
        (token_hash, expires_at, ip_address)
       VALUES (
         $1,
         NOW() + INTERVAL '8 hours',
         $2
       )
       RETURNING id, created_at, expires_at`,
      [tokenHash, ip]
    );

    return json({
      success: true,
      message: "Login admin berhasil.",
      data: {
        token,
        token_type: "Bearer",
        expires_in: SESSION_DURATION_HOURS * 60 * 60,
        created_at: session.rows[0].created_at,
        expires_at: session.rows[0].expires_at
      }
    });

  } catch (error) {
    console.error("Login error:", error.message);

    return json({
      success: false,
      error: "Terjadi kesalahan saat login."
    }, 500);
  }
}

// =====================================================
// ADMIN SESSION VALIDATION
// =====================================================

async function validateAdminSession(request, env) {
  const token = getBearerToken(request);

  if (!token || token.length !== 64) {
    return null;
  }

  const tokenHash = await sha256(token);

  const result = await queryDatabase(
    env,
    `SELECT id, expires_at
     FROM admin_sessions
     WHERE token_hash = $1
       AND revoked_at IS NULL
       AND expires_at > NOW()
     LIMIT 1`,
    [tokenHash]
  );

  return result.rows[0] || null;
}

async function checkAdminSession(request, env) {
  try {
    const session = await validateAdminSession(request, env);

    if (!session) {
      return json({
        success: false,
        error: "Sesi admin tidak valid atau sudah kedaluwarsa."
      }, 401);
    }

    return json({
      success: true,
      message: "Sesi admin aktif.",
      data: {
        expires_at: session.expires_at
      }
    });

  } catch (error) {
    console.error("Session error:", error.message);

    return json({
      success: false,
      error: "Gagal memeriksa sesi admin."
    }, 500);
  }
}

// =====================================================
// ADMIN LOGOUT
// =====================================================

async function adminLogout(request, env) {
  try {
    const token = getBearerToken(request);

    if (!token || token.length !== 64) {
      return json({
        success: false,
        error: "Token tidak ditemukan."
      }, 401);
    }

    const tokenHash = await sha256(token);

    const result = await queryDatabase(
      env,
      `UPDATE admin_sessions
       SET revoked_at = NOW()
       WHERE token_hash = $1
         AND revoked_at IS NULL
       RETURNING id`,
      [tokenHash]
    );

    if (result.rowCount === 0) {
      return json({
        success: false,
        error: "Sesi tidak ditemukan atau sudah dicabut."
      }, 401);
    }

    return json({
      success: true,
      message: "Logout berhasil."
    });

  } catch (error) {
    console.error("Logout error:", error.message);

    return json({
      success: false,
      error: "Gagal melakukan logout."
    }, 500);
  }
}

// =====================================================
// UPLOAD EXCEL
// =====================================================

async function processUpload(request, env) {
  // Validasi token sesi admin
  const session = await validateAdminSession(request, env);

  if (!session) {
    return json({
      success: false,
      error: "Upload ditolak. Sesi admin tidak valid."
    }, 401);
  }

  let form;

  try {
    form = await request.formData();
  } catch {
    return json({
      success: false,
      error: "Format upload tidak valid."
    }, 400);
  }

  const file = form.get("file");

  if (!file || typeof file.arrayBuffer !== "function") {
    return json({
      success: false,
      error: "File Excel tidak ditemukan. Gunakan field bernama file."
    }, 400);
  }

  const filename = String(file.name || "realtime.xlsx");
  const uploadedAt = new Date();

  let uploadId = null;
  let client = null;
  let transactionStarted = false;

  try {
    // Catat percobaan upload
    const history = await queryDatabase(
      env,
      `INSERT INTO upload_history
        (filename, uploaded_at, process_status)
       VALUES ($1, $2, 'PROCESSING')
       RETURNING id`,
      [filename, uploadedAt]
    );

    uploadId = history.rows[0].id;

    // Baca Excel
    const buffer = await file.arrayBuffer();

    const workbook = XLSX.read(buffer, {
      type: "array",
      cellDates: true
    });

    const sheetName = workbook.SheetNames.includes("Sheet1")
      ? "Sheet1"
      : workbook.SheetNames[0];

    if (!sheetName) {
      throw new Error("Sheet Excel tidak ditemukan.");
    }

    const sheet = workbook.Sheets[sheetName];

    const rows = XLSX.utils.sheet_to_json(sheet, {
      header: 1,
      defval: null,
      raw: true
    });

    // Deteksi header otomatis
    let headerIndex = -1;
    let columns = {};

    for (let i = 0; i < Math.min(rows.length, 30); i++) {
      const headers = rows[i].map(normalize);

      const tidIndex = headers.indexOf("TID");
      const statusIndex = headers.indexOf("STATUSCHECK");

      if (tidIndex >= 0 && statusIndex >= 0) {
        headerIndex = i;

        columns = {
          tid: tidIndex,
          status: statusIndex,
          uniqueId: headers.indexOf("UNIQUEID"),
          timestamp: headers.indexOf("TIMESTAMP")
        };

        break;
      }
    }

    if (headerIndex < 0) {
      throw new Error(
        "Header TID dan STATUS_CHECK tidak ditemukan."
      );
    }

    client = new Client({
      connectionString: env.HYPERDRIVE.connectionString
    });

    await client.connect();

    const masterResult = await client.query(
      `SELECT tid
       FROM master_merchants
       WHERE is_active = true`
    );

    const masterTids = new Set(
      masterResult.rows.map(row => normalizeTID(row.tid))
    );

    const latestByTid = new Map();

    let totalRows = 0;
    let matchedRows = 0;
    let ignoredRows = 0;

    // Proses seluruh data Excel
    for (let i = headerIndex + 1; i < rows.length; i++) {
      const row = rows[i];

      if (!row || row.every(value =>
        value === null || value === undefined || value === ""
      )) {
        continue;
      }

      const tid = normalizeTID(row[columns.tid]);

      if (!tid) continue;

      totalRows++;

      const status = String(
        row[columns.status] ?? ""
      ).trim().toUpperCase();

      if (status !== "OK" && status !== "NOT OK") {
        throw new Error(
          `Status tidak valid pada baris Excel ${i + 1}: "${status}".`
        );
      }

      if (!masterTids.has(tid)) {
        ignoredRows++;
        continue;
      }

      matchedRows++;

      const uniqueId = columns.uniqueId >= 0
        ? String(row[columns.uniqueId] ?? "").trim()
        : "";

      const timestamp = columns.timestamp >= 0
        ? parseTimestamp(row[columns.timestamp], uploadedAt)
        : uploadedAt;

      const record = {
        tid,
        status,
        uniqueId,
        timestamp,
        rowNumber: i + 1
      };

      const previous = latestByTid.get(tid);

      if (
        !previous ||
        timestamp.getTime() > previous.timestamp.getTime() ||
        (
          timestamp.getTime() === previous.timestamp.getTime() &&
          i + 1 > previous.rowNumber
        )
      ) {
        latestByTid.set(tid, record);
      }
    }

    if (latestByTid.size === 0) {
      throw new Error(
        "Tidak ada TID master yang cocok dengan data realtime."
      );
    }

    const finalRows = Array.from(latestByTid.values());

    const okCount = finalRows.filter(
      row => row.status === "OK"
    ).length;

    const notOkCount = finalRows.filter(
      row => row.status === "NOT OK"
    ).length;

    // Transaksi penggantian realtime
    await client.query("BEGIN");
    transactionStarted = true;

    await client.query("DELETE FROM realtime_current");

    for (const row of finalRows) {
      await client.query(
        `INSERT INTO realtime_current
          (tid, unique_id, status_check, source_timestamp,
           upload_id, row_number, created_at)
         VALUES ($1, $2, $3, $4, $5, $6, NOW())`,
        [
          row.tid,
          row.uniqueId,
          row.status,
          row.timestamp,
          uploadId,
          row.rowNumber
        ]
      );
    }

    await client.query(
      `UPDATE upload_history
       SET process_status = 'SUCCESS',
           total_rows = $1,
           matched_rows = $2,
           matched_tid_count = $3,
           ok_count = $4,
           not_ok_count = $5,
           ignored_rows = $6,
           error_message = NULL
       WHERE id = $7`,
      [
        totalRows,
        matchedRows,
        finalRows.length,
        okCount,
        notOkCount,
        ignoredRows,
        uploadId
      ]
    );

    await client.query("COMMIT");
    transactionStarted = false;

    return json({
      success: true,
      message: "Upload realtime berhasil.",
      data: {
        upload_id: uploadId,
        filename,
        total_rows: totalRows,
        matched_rows: matchedRows,
        matched_tid_count: finalRows.length,
        ok_count: okCount,
        not_ok_count: notOkCount,
        ignored_rows: ignoredRows
      }
    });

  } catch (error) {
    if (client && transactionStarted) {
      await client.query("ROLLBACK").catch(() => {});
    }

    if (uploadId !== null) {
      await queryDatabase(
        env,
        `UPDATE upload_history
         SET process_status = 'FAILED',
             error_message = $1
         WHERE id = $2`,
        [String(error.message).slice(0, 2000), uploadId]
      ).catch(() => {});
    }

    return json({
      success: false,
      message: "Upload gagal. Data realtime sebelumnya tetap dipertahankan.",
      error: error.message
    }, 400);

  } finally {
    if (client) {
      await client.end().catch(() => {});
    }
  }
}
// =====================================================
// AUTOMATIC NATARU SYNC
// =====================================================

const NATARU_SOURCE_URL = "https://jms.my.id/report/nataru/";

function parseNataruTimestamp(value) {
  if (value instanceof Date && !isNaN(value.getTime())) {
    return value;
  }

  // Format sumber: YYYY-MM-DD HH:mm:ss (WIB)
  const match = String(value ?? "").trim().match(
    /^(\d{4})-(\d{2})-(\d{2})[ T](\d{2}):(\d{2}):(\d{2})$/
  );

  if (!match) {
    throw new Error(`Format TIMESTAMP Nataru tidak valid: ${value}`);
  }

  const [, y, mo, d, h, mi, s] = match;
  const year = Number(y);
  const month = Number(mo);
  const day = Number(d);
  const hour = Number(h);
  const minute = Number(mi);
  const second = Number(s);

  if (
    month < 1 || month > 12 ||
    day < 1 || day > 31 ||
    hour > 23 || minute > 59 || second > 59
  ) {
    throw new Error(`TIMESTAMP Nataru tidak valid: ${value}`);
  }

  // WIB = UTC+7. PostgreSQL menyimpan waktu sebagai UTC.
  const date = new Date(Date.UTC(
    year, month - 1, day, hour - 7, minute, second
  ));

  if (
    date.getUTCFullYear() !== year ||
    date.getUTCMonth() !== month - 1 ||
    date.getUTCDate() !== day
  ) {
    throw new Error(`Tanggal Nataru tidak valid: ${value}`);
  }

  return date;
}

async function findLatestNataruFile() {
  const response = await fetch(NATARU_SOURCE_URL, {
    headers: {
      "User-Agent": "Monitoring-Standby/1.0"
    }
  });

  if (!response.ok) {
    throw new Error(
      `Gagal membaca folder Nataru. HTTP ${response.status}`
    );
  }

  const html = await response.text();

  const regex =
    /href=["']([^"']*REPORT_NATARU_(\d{8})_(\d{6})\.xlsx)["']/gi;

  const files = [];
  let match;

  while ((match = regex.exec(html)) !== null) {
    const filename = match[1].split("/").pop();

    files.push({
      filename,
      timestamp: `${match[2]}_${match[3]}`,
      url: new URL(match[1], NATARU_SOURCE_URL).href
    });
  }

  if (files.length === 0) {
    throw new Error(
      "Tidak menemukan file REPORT_NATARU di folder JMS."
    );
  }

  files.sort((a, b) =>
    b.timestamp.localeCompare(a.timestamp)
  );

  return files[0];
}

function readNataruExcel(buffer) {
  const workbook = XLSX.read(buffer, {
    type: "array",
    cellDates: false
  });

  if (!workbook.SheetNames.length) {
    throw new Error("Sheet laporan Nataru tidak ditemukan.");
  }

  const sheet = workbook.Sheets[workbook.SheetNames[0]];

  const rows = XLSX.utils.sheet_to_json(sheet, {
    header: 1,
    defval: null,
    raw: true
  });

  // Alias nama header JMS ke nama kolom internal
  const headerAliases = {
    JOBID: [
      "JOBID",
      "JOBIDUNIQUEID",
      "UNIQUEID",
      "JOBNUMBER"
    ],
    TID: [
      "TID",
      "TERMINALID"
    ],
    TIMESTAMP: [
      "TIMESTAMP",
      "JOBTIMESTAMP",
      "CREATEDDATE",
      "CREATEDAT"
    ],
    KATEGORI: [
      "KATEGORI",
      "CATEGORY"
    ],
    PRIORITY: [
      "PRIORITY"
    ],
    JOBSTATUS: [
      "JOBSTATUS",
      "STATUSJOB"
    ],
    KAWASAN: [
      "KAWASAN",
      "AREA"
    ],
    WILAYAH: [
      "WILAYAH",
      "REGION"
    ],
    TOGROUP: [
      "TOGROUP",
      "GROUP",
      "TECHNICIANGROUP"
    ],
    SLAHOURS: [
      "SLAHOURS",
      "SLA",
      "SLAHOUR"
    ],
    ISOVERDUE: [
      "ISOVERDUE",
      "OVERDUE"
    ]
  };

  const required = Object.keys(headerAliases);

  let headerIndex = -1;
  let columns = {};

  // Cari baris header pada 30 baris pertama
  for (let i = 0; i < Math.min(rows.length, 30); i++) {
    const headers = rows[i].map(value => normalize(value ?? ""));

    const mappedColumns = {};

    for (const field of required) {
      const aliases = headerAliases[field];

      const index = headers.findIndex(header =>
        aliases.includes(header)
      );

      if (index >= 0) {
        mappedColumns[field] = index;
      }
    }

    if (required.every(field =>
      mappedColumns[field] !== undefined
    )) {
      headerIndex = i;
      columns = mappedColumns;
      break;
    }
  }

  if (headerIndex < 0) {
    throw new Error(
      "Struktur kolom Excel Nataru tidak sesuai. " +
      "Header wajib yang belum ditemukan: " +
      required.join(", ")
    );
  }

  const records = [];
  const latestByJob = new Map();

  let totalRows = 0;

  for (let i = headerIndex + 1; i < rows.length; i++) {
    const row = rows[i];

    if (!row || row.every(v =>
      v === null || v === undefined || v === ""
    )) {
      continue;
    }

    totalRows++;

    const jobId = String(
      row[columns.JOBID] ?? ""
    ).trim();

    const tid = normalizeTID(row[columns.TID]);

    if (!jobId || !tid) {
      throw new Error(
        `JOB_ID atau TID kosong pada baris ${i + 1}.`
      );
    }

    const timestamp = parseNataruTimestamp(
      row[columns.TIMESTAMP]
    );

    const priorityValue = row[columns.PRIORITY];

    const priority =
      priorityValue === null || priorityValue === ""
        ? null
        : Number(priorityValue);

    if (
      priority !== null &&
      ![1, 2, 3].includes(priority)
    ) {
      throw new Error(
        `PRIORITY tidak valid pada baris ${i + 1}.`
      );
    }

    const slaHours = Number(row[columns.SLAHOURS]);

    if (!Number.isFinite(slaHours) || slaHours < 0) {
      throw new Error(
        `SLA_HOURS tidak valid pada baris ${i + 1}.`
      );
    }

    const record = {
      jobId,
      tid,
      timestamp,
      kategori: String(
        row[columns.KATEGORI] ?? ""
      ).trim(),
      priority,
      jobStatus: String(
        row[columns.JOBSTATUS] ?? ""
      ).trim(),
      kawasan: String(
        row[columns.KAWASAN] ?? ""
      ).trim(),
      wilayah: String(
        row[columns.WILAYAH] ?? ""
      ).trim(),
      toGroup: String(
        row[columns.TOGROUP] ?? ""
      ).trim(),
      slaHours,
      isOverdue: String(
        row[columns.ISOVERDUE] ?? ""
      ).trim().toUpperCase(),
      rowNumber: i + 1
    };

    const previous = latestByJob.get(jobId);

    if (
      !previous ||
      timestamp.getTime() > previous.timestamp.getTime() ||
      (
        timestamp.getTime() === previous.timestamp.getTime() &&
        record.rowNumber > previous.rowNumber
      )
    ) {
      latestByJob.set(jobId, record);
    }
  }

  if (totalRows === 0) {
    throw new Error(
      "Laporan Nataru kosong. Data lama tidak akan dihapus."
    );
  }

  return {
    totalRows,
    records: Array.from(latestByJob.values())
  };
}

async function syncNataru(env) {
  let historyId = null;
  let client = null;
  let transactionStarted = false;

  try {
    const latestFile = await findLatestNataruFile();

    const previous = await queryDatabase(
      env,
      `SELECT filename
       FROM nataru_sync_history
       WHERE process_status IN ('SUCCESS', 'NO_MATCH')
       ORDER BY synced_at DESC, id DESC
       LIMIT 1`
    );

    // Catat waktu pemeriksaan meskipun file tidak berubah.
if (previous.rows[0]?.filename === latestFile.filename) {
  await queryDatabase(
    env,
    `UPDATE nataru_sync_history
     SET last_checked_at = NOW()
     WHERE id = (
       SELECT id
       FROM nataru_sync_history
       WHERE filename = $1
         AND process_status IN ('SUCCESS', 'NO_MATCH')
       ORDER BY synced_at DESC, id DESC
       LIMIT 1
     )`,
    [latestFile.filename]
  );

  return {
    success: true,
    skipped: true,
    message: "Laporan Nataru belum berubah.",
    filename: latestFile.filename
  };
}

    const download = await fetch(latestFile.url);

    if (!download.ok) {
      throw new Error(
        `Gagal mengunduh Excel. HTTP ${download.status}`
      );
    }

    const buffer = await download.arrayBuffer();

    const parsed = readNataruExcel(buffer);

    const history = await queryDatabase(
      env,
     `INSERT INTO nataru_sync_history
  (filename, process_status, total_rows, last_checked_at)
 VALUES ($1, 'PROCESSING', $2, NOW())
 RETURNING id`,
      [latestFile.filename, parsed.totalRows]
    );

    historyId = history.rows[0].id;

    client = new Client({
      connectionString: env.HYPERDRIVE.connectionString
    });

    await client.connect();

    const masterResult = await client.query(
      `SELECT tid
       FROM master_merchants
       WHERE is_active = true`
    );

    const masterTids = new Set(
      masterResult.rows.map(row => normalizeTID(row.tid))
    );

    const matched = parsed.records.filter(
      row => masterTids.has(row.tid)
    );

    const ignoredRows = parsed.records.length - matched.length;
    // Jika tidak ada JOB yang cocok, pertahankan snapshot sebelumnya.
if (matched.length === 0) {
  await queryDatabase(
    env,
    `UPDATE nataru_sync_history
     SET process_status = 'NO_MATCH',
         matched_jobs = 0,
         ignored_rows = $1,
         synced_at = NOW()
     WHERE id = $2`,
    [ignoredRows, historyId]
  );

  return {
    success: true,
    no_match: true,
    message: "Tidak ada JOB yang cocok dengan master merchant. Data aktif sebelumnya dipertahankan.",
    filename: latestFile.filename,
    total_rows: parsed.totalRows,
    matched_jobs: 0,
    ignored_rows: ignoredRows
  };
}

    // Hitung SLA deadline dari timestamp sumber + SLA_HOURS.
    for (const row of matched) {
      row.slaDueAt = new Date(
        row.timestamp.getTime() + row.slaHours * 60 * 60 * 1000
      );
    }

    await client.query("BEGIN");
    transactionStarted = true;

    // Snapshot: data lama diganti hanya setelah Excel valid.
    await client.query("DELETE FROM nataru_jobs_current");

    for (const row of matched) {
      await client.query(
        `INSERT INTO nataru_jobs_current (
          job_id, tid, timestamp_source, kategori, priority,
          job_status, kawasan, wilayah, to_group, sla_hours,
          is_overdue_source, sla_due_at, source_filename, synced_at
        ) VALUES (
          $1, $2, $3, $4, $5,
          $6, $7, $8, $9, $10,
          $11, $12, $13, NOW()
        )`,
        [
          row.jobId,
          row.tid,
          row.timestamp,
          row.kategori,
          row.priority,
          row.jobStatus,
          row.kawasan,
          row.wilayah,
          row.toGroup,
          row.slaHours,
          row.isOverdue,
          row.slaDueAt,
          latestFile.filename
        ]
      );
    }

    await client.query(
      `UPDATE nataru_sync_history
       SET process_status = 'SUCCESS',
           matched_jobs = $1,
           ignored_rows = $2,
           synced_at = NOW()
       WHERE id = $3`,
      [matched.length, ignoredRows, historyId]
    );

    await client.query("COMMIT");
    transactionStarted = false;

    return {
      success: true,
      filename: latestFile.filename,
      total_rows: parsed.totalRows,
      matched_jobs: matched.length,
      ignored_rows: ignoredRows
    };

  } catch (error) {
    if (client && transactionStarted) {
      await client.query("ROLLBACK").catch(() => {});
    }

    if (historyId !== null) {
      await queryDatabase(
        env,
        `UPDATE nataru_sync_history
         SET process_status = 'FAILED',
             error_message = $1,
             synced_at = NOW()
         WHERE id = $2`,
        [String(error.message).slice(0, 2000), historyId]
      ).catch(() => {});
    }

    console.error("Nataru sync error:", error.message);

    return {
      success: false,
      error: error.message
    };

  } finally {
    if (client) {
      await client.end().catch(() => {});
    }
  }
}
// =====================================================
// UPLOAD HISTORY
// =====================================================

async function getUploadHistory(request, env, url) {
  const session = await validateAdminSession(request, env);

  if (!session) {
    return json({
      success: false,
      error: "Akses ditolak. Sesi admin tidak valid."
    }, 401);
  }

  const limit = Math.min(
    Math.max(Number(url.searchParams.get("limit")) || 20, 1),
    100
  );

  const offset = Math.max(
    Number(url.searchParams.get("offset")) || 0,
    0
  );

  try {
    const result = await queryDatabase(
      env,
      `SELECT
         id,
         filename,
         uploaded_at,
         process_status,
         total_rows,
         matched_rows,
         matched_tid_count,
         ok_count,
         not_ok_count,
         ignored_rows,
         error_message
       FROM upload_history
       ORDER BY uploaded_at DESC, id DESC
       LIMIT $1 OFFSET $2`,
      [limit, offset]
    );

    const countResult = await queryDatabase(
      env,
      `SELECT COUNT(*) AS total
       FROM upload_history`
    );

    return json({
      success: true,
      data: result.rows,
      pagination: {
        total: Number(countResult.rows[0].total),
        limit,
        offset,
        has_more:
          offset + result.rows.length <
          Number(countResult.rows[0].total)
      }
    });

  } catch (error) {
    console.error("Upload history error:", error.message);

    return json({
      success: false,
      error: "Gagal mengambil riwayat upload."
    }, 500);
  }
}

// =====================================================
// MAIN ROUTER
// =====================================================
async function hashTechnicianPassword(password) {
  const encoder = new TextEncoder();
  const salt = crypto.getRandomValues(new Uint8Array(16));

  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(password),
    "PBKDF2",
    false,
    ["deriveBits"]
  );

  const iterations = 100000;

  const bits = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      salt,
      iterations,
      hash: "SHA-256"
    },
    key,
    256
  );

  const toHex = (bytes) =>
    Array.from(bytes)
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("");

  return `pbkdf2$${iterations}$${toHex(salt)}$${toHex(
    new Uint8Array(bits)
  )}`;
}

// MEMBUAT AKUN TEKNISI
async function createTechnician(request, env) {
  const admin = await validateAdminSession(request, env);

  if (!admin) {
    return json({
      success: false,
      error: "Sesi Admin tidak valid."
    }, 401);
  }

  let body;

  try {
    body = await request.json();
  } catch {
    return json({
      success: false,
      error: "Format JSON tidak valid."
    }, 400);
  }

  const employeeId = String(body.employee_id || "").trim();
  const fullName = String(body.full_name || "").trim();
  const phone = String(body.phone || "").trim();

  if (!employeeId || !fullName || !phone) {
    return json({
      success: false,
      error: "ID karyawan, nama lengkap, dan nomor HP wajib diisi."
    }, 400);
  }

  if (employeeId.length > 50 || fullName.length > 150 || phone.length > 20) {
    return json({
      success: false,
      error: "Panjang data melebihi batas."
    }, 400);
  }

  try {
    const passwordHash = await hashTechnicianPassword(fullName);

    const result = await queryDatabase(
      env,
      `INSERT INTO technicians (
         employee_id,
         full_name,
         phone,
         password_hash,
         must_change_password,
         is_active
       )
       VALUES ($1, $2, $3, $4, TRUE, TRUE)
       RETURNING id, employee_id, full_name, phone, is_active, created_at`,
      [employeeId, fullName, phone, passwordHash]
    );

    return json({
      success: true,
      message: "Akun teknisi berhasil dibuat.",
      data: result.rows[0]
    });

  } catch (error) {
    if (error.code === "23505") {
      return json({
        success: false,
        error: "ID karyawan atau nomor HP sudah terdaftar."
      }, 409);
    }

    throw error;
  }
}

// DAFTAR AKUN TEKNISI
async function getTechnicians(request, env) {
  const admin = await validateAdminSession(request, env);

  if (!admin) {
    return json({
      success: false,
      error: "Sesi Admin tidak valid."
    }, 401);
  }

  const result = await queryDatabase(
    env,
    `SELECT
       t.id,
       t.employee_id,
       t.full_name,
       t.phone,
       t.must_change_password,
       t.is_active,
       t.created_at,
       (
         SELECT COUNT(*)
         FROM technician_sessions s
         WHERE s.technician_id = t.id
           AND s.revoked_at IS NULL
           AND s.expires_at > NOW()
       ) AS active_sessions
     FROM technicians t
     ORDER BY t.full_name ASC`
  );

  return json({
    success: true,
    count: result.rowCount,
    data: result.rows
  });
}

// AKTIFKAN / NONAKTIFKAN AKUN TEKNISI
async function updateTechnicianStatus(request, env, id) {
  const admin = await validateAdminSession(request, env);

  if (!admin) {
    return json({
      success: false,
      error: "Sesi Admin tidak valid."
    }, 401);
  }

  const technicianId = Number(id);

  if (!Number.isSafeInteger(technicianId) || technicianId <= 0) {
    return json({
      success: false,
      error: "ID teknisi tidak valid."
    }, 400);
  }

  let body;

  try {
    body = await request.json();
  } catch {
    return json({
      success: false,
      error: "Format JSON tidak valid."
    }, 400);
  }

  if (typeof body.is_active !== "boolean") {
    return json({
      success: false,
      error: "is_active harus bernilai true atau false."
    }, 400);
  }

  const result = await queryDatabase(
    env,
    `UPDATE technicians
     SET is_active = $1,
         updated_at = NOW()
     WHERE id = $2
     RETURNING id, employee_id, full_name, phone, is_active`,
    [body.is_active, technicianId]
  );

  if (result.rowCount === 0) {
    return json({
      success: false,
      error: "Akun teknisi tidak ditemukan."
    }, 404);
  }

  // Jika akun dinonaktifkan, cabut seluruh sesi
  // dan nonaktifkan seluruh perangkatnya.
  if (!body.is_active) {
    await queryDatabase(
      env,
      `UPDATE technician_sessions
       SET revoked_at = NOW()
       WHERE technician_id = $1
         AND revoked_at IS NULL`,
      [technicianId]
    );

    await queryDatabase(
      env,
      `UPDATE technician_devices
       SET is_active = FALSE,
           updated_at = NOW()
       WHERE technician_id = $1`,
      [technicianId]
    );
  }

  return json({
    success: true,
    message: body.is_active
      ? "Akun teknisi berhasil diaktifkan."
      : "Akun teknisi dinonaktifkan. Seluruh sesi login telah dicabut.",
    data: result.rows[0]
  });
}

// =============================================
// TECHNICIAN AUTHENTICATION
// =============================================

async function verifyTechnicianPassword(password, storedHash) {
  try {
    const parts = storedHash.split("$");

    if (parts.length !== 4 || parts[0] !== "pbkdf2") {
      return false;
    }

    const iterations = Number(parts[1]);
    const saltHex = parts[2];
    const expectedHex = parts[3];

    if (
      !Number.isInteger(iterations) ||
      iterations < 1 ||
      iterations > 100000
    ) {
      return false;
    }

    const hexToBytes = (hex) =>
      new Uint8Array(
        hex.match(/.{1,2}/g).map((byte) => parseInt(byte, 16))
      );

    const encoder = new TextEncoder();

    const key = await crypto.subtle.importKey(
      "raw",
      encoder.encode(password),
      "PBKDF2",
      false,
      ["deriveBits"]
    );

    const bits = await crypto.subtle.deriveBits(
      {
        name: "PBKDF2",
        salt: hexToBytes(saltHex),
        iterations,
        hash: "SHA-256"
      },
      key,
      256
    );

    const actual = Array.from(new Uint8Array(bits))
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("");

    return actual === expectedHex;
  } catch {
    return false;
  }
}

async function technicianTokenHash(token) {
  const data = new TextEncoder().encode(token);
  const digest = await crypto.subtle.digest("SHA-256", data);

  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

async function technicianLogin(request, env) {
  let body;

  try {
    body = await request.json();
  } catch {
    return json({
      success: false,
      error: "Format JSON tidak valid."
    }, 400);
  }

  const phone = String(body.phone || "").trim();
  const password = String(body.password || "");
  const pin = String(body.pin || "").trim();
  const deviceName = String(
    body.device_name || "Perangkat Teknisi"
  ).trim();

  if (!phone || !password) {
    return json({
      success: false,
      error: "Nomor HP dan password wajib diisi."
    }, 400);
  }

  if (!/^08\d{8,13}$/.test(phone)) {
    return json({
      success: false,
      error: "Format nomor HP tidak valid."
    }, 400);
  }

  // BATAS 5 PERCOBAAN GAGAL DALAM 15 MENIT
  const attempts = await queryDatabase(
    env,
    `SELECT COUNT(*) AS total
     FROM technician_login_attempts
     WHERE phone = $1
       AND is_success = FALSE
       AND attempted_at > NOW() - INTERVAL '15 minutes'`,
    [phone]
  );

  if (Number(attempts.rows[0].total) >= 5) {
    return json({
      success: false,
      error: "Terlalu banyak percobaan login. Silakan coba lagi setelah 15 menit."
    }, 429);
  }

  const result = await queryDatabase(
    env,
    `SELECT
       id,
       employee_id,
       full_name,
       phone,
       password_hash,
       must_change_password,
       is_active
     FROM technicians
     WHERE phone = $1
     LIMIT 1`,
    [phone]
  );

  const technician = result.rows[0] || null;

  let passwordValid = false;

  if (technician && technician.is_active) {
    passwordValid = await verifyTechnicianPassword(
      password,
      technician.password_hash
    );
  }

  // PIN HANYA DIPERLUKAN PADA AKTIVASI PERTAMA
  const pinValid = technician &&
    !technician.must_change_password
      ? true
      : /^\d{4}$/.test(pin) && pin === phone.slice(-4);

  if (
    !technician ||
    !technician.is_active ||
    !passwordValid ||
    !pinValid
  ) {
    await queryDatabase(
      env,
      `INSERT INTO technician_login_attempts (
         phone,
         ip_address,
         is_success
       )
       VALUES ($1, $2, FALSE)`,
      [phone, getClientIP(request)]
    );

    return json({
      success: false,
      error: "Nomor HP, password, atau PIN salah."
    }, 401);
  }

  // CATAT LOGIN BERHASIL
  await queryDatabase(
    env,
    `INSERT INTO technician_login_attempts (
       phone,
       ip_address,
       is_success
     )
     VALUES ($1, $2, TRUE)`,
    [phone, getClientIP(request)]
  );

  const randomBytes = crypto.getRandomValues(
    new Uint8Array(32)
  );

  const token = Array.from(randomBytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");

  const tokenHash = await technicianTokenHash(token);

  const session = await queryDatabase(
    env,
    `INSERT INTO technician_sessions (
       technician_id,
       token_hash,
       device_name,
       expires_at
     )
     VALUES ($1, $2, $3, NOW() + INTERVAL '8 hours')
     RETURNING id, expires_at`,
    [
      technician.id,
      tokenHash,
      deviceName.slice(0, 150)
    ]
  );

  return json({
    success: true,
    message: "Login teknisi berhasil.",
    token,
    expires_at: session.rows[0].expires_at,
    must_change_password: technician.must_change_password,
    technician: {
      id: technician.id,
      employee_id: technician.employee_id,
      full_name: technician.full_name,
      phone: technician.phone
    }
  });
}
// GANTI PASSWORD TEKNISI
async function changeTechnicianPassword(request, env) {
  const authHeader = request.headers.get("Authorization") || "";
  const token = authHeader.startsWith("Bearer ")
    ? authHeader.slice(7).trim()
    : "";

  if (!token) {
    return json({
      success: false,
      error: "Token teknisi tidak ditemukan."
    }, 401);
  }

  const tokenHash = await technicianTokenHash(token);

  const sessionResult = await queryDatabase(
    env,
    `SELECT
       s.id AS session_id,
       t.id AS technician_id,
       t.must_change_password,
       t.is_active
     FROM technician_sessions s
     JOIN technicians t ON t.id = s.technician_id
     WHERE s.token_hash = $1
       AND s.revoked_at IS NULL
       AND s.expires_at > NOW()
     LIMIT 1`,
    [tokenHash]
  );

  if (
    sessionResult.rowCount === 0 ||
    !sessionResult.rows[0].is_active
  ) {
    return json({
      success: false,
      error: "Sesi teknisi tidak valid atau sudah kedaluwarsa."
    }, 401);
  }

  let body;

  try {
    body = await request.json();
  } catch {
    return json({
      success: false,
      error: "Format JSON tidak valid."
    }, 400);
  }

  const newPassword = String(body.new_password || "");

  if (newPassword.length < 8 || newPassword.length > 128) {
    return json({
      success: false,
      error: "Password baru harus terdiri dari 8 sampai 128 karakter."
    }, 400);
  }

  const newHash = await hashTechnicianPassword(newPassword);
  const technicianId = sessionResult.rows[0].technician_id;

  await queryDatabase(
    env,
    `UPDATE technicians
     SET password_hash = $1,
         must_change_password = FALSE,
         updated_at = NOW()
     WHERE id = $2`,
    [newHash, technicianId]
  );

  return json({
    success: true,
    message: "Password berhasil diperbarui."
  });
}

// =============================================
// TECHNICIAN SESSION
// =============================================

async function getTechnicianSession(request, env) {
  const authHeader = request.headers.get("Authorization") || "";
  const token = authHeader.startsWith("Bearer ")
    ? authHeader.slice(7).trim()
    : "";

  if (!token) {
    return null;
  }

  const tokenHash = await technicianTokenHash(token);

  const result = await queryDatabase(
    env,
    `SELECT
       s.id AS session_id,
       s.expires_at,
       s.device_name,
       t.id AS technician_id,
       t.employee_id,
       t.full_name,
       t.phone,
       t.must_change_password,
       t.is_active
     FROM technician_sessions s
     JOIN technicians t ON t.id = s.technician_id
     WHERE s.token_hash = $1
       AND s.revoked_at IS NULL
       AND s.expires_at > NOW()
       AND t.is_active = TRUE
     LIMIT 1`,
    [tokenHash]
  );

  return result.rows[0] || null;
}

// CEK SESI TEKNISI
async function checkTechnicianSession(request, env) {
  const session = await getTechnicianSession(request, env);

  if (!session) {
    return json({
      success: false,
      authenticated: false,
      error: "Sesi teknisi tidak valid atau sudah berakhir."
    }, 401);
  }

  return json({
    success: true,
    authenticated: true,
    must_change_password: session.must_change_password,
    expires_at: session.expires_at,
    device_name: session.device_name,
    technician: {
      id: session.technician_id,
      employee_id: session.employee_id,
      full_name: session.full_name,
      phone: session.phone
    }
  });
}

// LOGOUT SATU PERANGKAT
async function technicianLogout(request, env) {
  const session = await getTechnicianSession(request, env);

  if (!session) {
    return json({
      success: false,
      error: "Sesi teknisi tidak valid atau sudah berakhir."
    }, 401);
  }

  await queryDatabase(
    env,
    `UPDATE technician_sessions
     SET revoked_at = NOW()
     WHERE id = $1
       AND revoked_at IS NULL`,
    [session.session_id]
  );

  await queryDatabase(
    env,
    `UPDATE technician_devices
     SET is_active = FALSE,
         updated_at = NOW()
     WHERE session_id = $1`,
    [session.session_id]
  );

  return json({
    success: true,
    message: "Logout berhasil. Sesi perangkat ini telah berakhir."
  });
}

import { Client } from "pg";
import * as XLSX from "xlsx";

// =====================================================
// CONFIGURATION
// =====================================================

const SESSION_DURATION_HOURS = 8;
const LOGIN_MAX_ATTEMPTS = 5;
const LOGIN_WINDOW_MINUTES = 15;

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization"
};

function json(data, status = 200) {
  return Response.json(data, {
    status,
    headers: {
      ...corsHeaders,
      "Cache-Control": "no-store"
    }
  });
}

// =====================================================
// GENERAL HELPERS
// =====================================================

function normalize(value) {
  return String(value ?? "")
    .trim()
    .toUpperCase()
    .replace(/[^A-Z0-9]/g, "");
}

function normalizeTID(value) {
  if (value === null || value === undefined) return "";
  return String(value).trim();
}

async function queryDatabase(env, sql, params = []) {
  const client = new Client({
    connectionString: env.HYPERDRIVE.connectionString
  });

  try {
    await client.connect();
    return await client.query(sql, params);
  } finally {
    await client.end().catch(() => {});
  }
}

function getClientIP(request) {
  return request.headers.get("CF-Connecting-IP") || "unknown";
}

function getBearerToken(request) {
  const authorization = request.headers.get("Authorization") || "";
  const match = authorization.match(/^Bearer\s+(.+)$/i);
  return match ? match[1].trim() : null;
}

function bytesToHex(bytes) {
  return Array.from(bytes)
    .map(byte => byte.toString(16).padStart(2, "0"))
    .join("");
}

async function sha256(value) {
  const encoded = new TextEncoder().encode(value);
  const digest = await crypto.subtle.digest("SHA-256", encoded);
  return bytesToHex(new Uint8Array(digest));
}

// HMAC untuk verifikasi PIN tanpa menyimpan PIN asli di database
async function createPinDigest(pin, secret) {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );

  const signature = await crypto.subtle.sign(
    "HMAC",
    key,
    new TextEncoder().encode(pin)
  );

  return bytesToHex(new Uint8Array(signature));
}

function constantTimeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") {
    return false;
  }

  let difference = a.length ^ b.length;
  const length = Math.max(a.length, b.length);

  for (let i = 0; i < length; i++) {
    difference |=
      (a.charCodeAt(i) || 0) ^
      (b.charCodeAt(i) || 0);
  }

  return difference === 0;
}

function generateSessionToken() {
  const bytes = crypto.getRandomValues(new Uint8Array(32));

  return bytesToHex(bytes);
}

function parseTimestamp(value, fallback) {
  if (value === null || value === undefined || value === "") {
    return fallback;
  }

  if (value instanceof Date && !isNaN(value.getTime())) {
    return value;
  }

  if (typeof value === "number") {
    const parsed = XLSX.SSF.parse_date_code(value);

    if (!parsed) {
      throw new Error("Format TIMESTAMP Excel tidak valid.");
    }

    return new Date(Date.UTC(
      parsed.y,
      parsed.m - 1,
      parsed.d,
      parsed.H,
      parsed.M,
      Math.floor(parsed.S)
    ));
  }

  const text = String(value).trim();

  const indo = text.match(
    /^(\d{1,2})\/(\d{1,2})\/(\d{4})(?:\s+(\d{1,2}):(\d{2})(?::(\d{2}))?)?$/
  );

  if (indo) {
    const day = Number(indo[1]);
    const month = Number(indo[2]);
    const year = Number(indo[3]);
    const hour = Number(indo[4] || 0);
    const minute = Number(indo[5] || 0);
    const second = Number(indo[6] || 0);

    const date = new Date(Date.UTC(
      year,
      month - 1,
      day,
      hour,
      minute,
      second
    ));

    if (
      date.getUTCFullYear() !== year ||
      date.getUTCMonth() !== month - 1 ||
      date.getUTCDate() !== day ||
      hour > 23 ||
      minute > 59 ||
      second > 59
    ) {
      throw new Error(`TIMESTAMP tidak valid: ${value}`);
    }

    return date;
  }

  const date = new Date(text);

  if (isNaN(date.getTime())) {
    throw new Error(`TIMESTAMP tidak valid: ${value}`);
  }

  return date;
}

// =====================================================
// ADMIN LOGIN
// =====================================================

async function adminLogin(request, env) {
  if (!env.ADMIN_PIN || !env.ADMIN_SESSION_SECRET) {
    return json({
      success: false,
      error: "ADMIN_PIN atau ADMIN_SESSION_SECRET belum dikonfigurasi."
    }, 500);
  }

  if (env.ADMIN_SESSION_SECRET.length < 32) {
    return json({
      success: false,
      error: "ADMIN_SESSION_SECRET minimal 32 karakter."
    }, 500);
  }

  let body;

  try {
    body = await request.json();
  } catch {
    return json({
      success: false,
      error: "Format permintaan login tidak valid."
    }, 400);
  }

  const pin = String(body.pin ?? "");

  if (!/^\d{4,12}$/.test(pin)) {
    return json({
      success: false,
      error: "PIN harus terdiri dari 4 sampai 12 angka."
    }, 400);
  }

  const ip = getClientIP(request);

  try {
    // Hitung percobaan login secara atomik
    const attemptResult = await queryDatabase(
      env,
      `INSERT INTO admin_login_attempts
        (ip_address, attempt_count, window_started_at)
       VALUES ($1, 1, NOW())
       ON CONFLICT (ip_address)
       DO UPDATE SET
         attempt_count = CASE
           WHEN admin_login_attempts.window_started_at
             <= NOW() - INTERVAL '15 minutes'
           THEN 1
           ELSE admin_login_attempts.attempt_count + 1
         END,
         window_started_at = CASE
           WHEN admin_login_attempts.window_started_at
             <= NOW() - INTERVAL '15 minutes'
           THEN NOW()
           ELSE admin_login_attempts.window_started_at
         END,
         blocked_until = CASE
           WHEN admin_login_attempts.window_started_at
             <= NOW() - INTERVAL '15 minutes'
           THEN NULL
           WHEN admin_login_attempts.attempt_count + 1 >= 5
           THEN NOW() + INTERVAL '15 minutes'
           ELSE admin_login_attempts.blocked_until
         END
       RETURNING attempt_count, blocked_until`,
      [ip]
    );

    const attempt = attemptResult.rows[0];

    if (
      attempt.blocked_until &&
      new Date(attempt.blocked_until).getTime() > Date.now()
    ) {
      return json({
        success: false,
        error: "Terlalu banyak percobaan login. Coba lagi setelah 15 menit."
      }, 429);
    }

    const expected = await createPinDigest(
      env.ADMIN_PIN,
      env.ADMIN_SESSION_SECRET
    );

    const received = await createPinDigest(
      pin,
      env.ADMIN_SESSION_SECRET
    );

    if (!constantTimeEqual(expected, received)) {
      return json({
        success: false,
        error: "PIN admin salah.",
        remaining_attempts: Math.max(
          0,
          LOGIN_MAX_ATTEMPTS - Number(attempt.attempt_count)
        )
      }, 401);
    }

    // Login berhasil: hapus penghitung percobaan
    await queryDatabase(
      env,
      `DELETE FROM admin_login_attempts
       WHERE ip_address = $1`,
      [ip]
    );

    // Buat token sesi
    const token = generateSessionToken();
    const tokenHash = await sha256(token);

    const session = await queryDatabase(
      env,
      `INSERT INTO admin_sessions
        (token_hash, expires_at, ip_address)
       VALUES (
         $1,
         NOW() + INTERVAL '8 hours',
         $2
       )
       RETURNING id, created_at, expires_at`,
      [tokenHash, ip]
    );

    return json({
      success: true,
      message: "Login admin berhasil.",
      data: {
        token,
        token_type: "Bearer",
        expires_in: SESSION_DURATION_HOURS * 60 * 60,
        created_at: session.rows[0].created_at,
        expires_at: session.rows[0].expires_at
      }
    });

  } catch (error) {
    console.error("Login error:", error.message);

    return json({
      success: false,
      error: "Terjadi kesalahan saat login."
    }, 500);
  }
}

// =====================================================
// ADMIN SESSION VALIDATION
// =====================================================

async function validateAdminSession(request, env) {
  const token = getBearerToken(request);

  if (!token || token.length !== 64) {
    return null;
  }

  const tokenHash = await sha256(token);

  const result = await queryDatabase(
    env,
    `SELECT id, expires_at
     FROM admin_sessions
     WHERE token_hash = $1
       AND revoked_at IS NULL
       AND expires_at > NOW()
     LIMIT 1`,
    [tokenHash]
  );

  return result.rows[0] || null;
}

async function checkAdminSession(request, env) {
  try {
    const session = await validateAdminSession(request, env);

    if (!session) {
      return json({
        success: false,
        error: "Sesi admin tidak valid atau sudah kedaluwarsa."
      }, 401);
    }

    return json({
      success: true,
      message: "Sesi admin aktif.",
      data: {
        expires_at: session.expires_at
      }
    });

  } catch (error) {
    console.error("Session error:", error.message);

    return json({
      success: false,
      error: "Gagal memeriksa sesi admin."
    }, 500);
  }
}

// =====================================================
// ADMIN LOGOUT
// =====================================================

async function adminLogout(request, env) {
  try {
    const token = getBearerToken(request);

    if (!token || token.length !== 64) {
      return json({
        success: false,
        error: "Token tidak ditemukan."
      }, 401);
    }

    const tokenHash = await sha256(token);

    const result = await queryDatabase(
      env,
      `UPDATE admin_sessions
       SET revoked_at = NOW()
       WHERE token_hash = $1
         AND revoked_at IS NULL
       RETURNING id`,
      [tokenHash]
    );

    if (result.rowCount === 0) {
      return json({
        success: false,
        error: "Sesi tidak ditemukan atau sudah dicabut."
      }, 401);
    }

    return json({
      success: true,
      message: "Logout berhasil."
    });

  } catch (error) {
    console.error("Logout error:", error.message);

    return json({
      success: false,
      error: "Gagal melakukan logout."
    }, 500);
  }
}

// =====================================================
// UPLOAD EXCEL
// =====================================================

async function processUpload(request, env) {
  // Validasi token sesi admin
  const session = await validateAdminSession(request, env);

  if (!session) {
    return json({
      success: false,
      error: "Upload ditolak. Sesi admin tidak valid."
    }, 401);
  }

  let form;

  try {
    form = await request.formData();
  } catch {
    return json({
      success: false,
      error: "Format upload tidak valid."
    }, 400);
  }

  const file = form.get("file");

  if (!file || typeof file.arrayBuffer !== "function") {
    return json({
      success: false,
      error: "File Excel tidak ditemukan. Gunakan field bernama file."
    }, 400);
  }

  const filename = String(file.name || "realtime.xlsx");
  const uploadedAt = new Date();

  let uploadId = null;
  let client = null;
  let transactionStarted = false;

  try {
    // Catat percobaan upload
    const history = await queryDatabase(
      env,
      `INSERT INTO upload_history
        (filename, uploaded_at, process_status)
       VALUES ($1, $2, 'PROCESSING')
       RETURNING id`,
      [filename, uploadedAt]
    );

    uploadId = history.rows[0].id;

    // Baca Excel
    const buffer = await file.arrayBuffer();

    const workbook = XLSX.read(buffer, {
      type: "array",
      cellDates: true
    });

    const sheetName = workbook.SheetNames.includes("Sheet1")
      ? "Sheet1"
      : workbook.SheetNames[0];

    if (!sheetName) {
      throw new Error("Sheet Excel tidak ditemukan.");
    }

    const sheet = workbook.Sheets[sheetName];

    const rows = XLSX.utils.sheet_to_json(sheet, {
      header: 1,
      defval: null,
      raw: true
    });

    // Deteksi header otomatis
    let headerIndex = -1;
    let columns = {};

    for (let i = 0; i < Math.min(rows.length, 30); i++) {
      const headers = rows[i].map(normalize);

      const tidIndex = headers.indexOf("TID");
      const statusIndex = headers.indexOf("STATUSCHECK");

      if (tidIndex >= 0 && statusIndex >= 0) {
        headerIndex = i;

        columns = {
          tid: tidIndex,
          status: statusIndex,
          uniqueId: headers.indexOf("UNIQUEID"),
          timestamp: headers.indexOf("TIMESTAMP")
        };

        break;
      }
    }

    if (headerIndex < 0) {
      throw new Error(
        "Header TID dan STATUS_CHECK tidak ditemukan."
      );
    }

    client = new Client({
      connectionString: env.HYPERDRIVE.connectionString
    });

    await client.connect();

    const masterResult = await client.query(
      `SELECT tid
       FROM master_merchants
       WHERE is_active = true`
    );

    const masterTids = new Set(
      masterResult.rows.map(row => normalizeTID(row.tid))
    );

    const latestByTid = new Map();

    let totalRows = 0;
    let matchedRows = 0;
    let ignoredRows = 0;

    // Proses seluruh data Excel
    for (let i = headerIndex + 1; i < rows.length; i++) {
      const row = rows[i];

      if (!row || row.every(value =>
        value === null || value === undefined || value === ""
      )) {
        continue;
      }

      const tid = normalizeTID(row[columns.tid]);

      if (!tid) continue;

      totalRows++;

      const status = String(
        row[columns.status] ?? ""
      ).trim().toUpperCase();

      if (status !== "OK" && status !== "NOT OK") {
        throw new Error(
          `Status tidak valid pada baris Excel ${i + 1}: "${status}".`
        );
      }

      if (!masterTids.has(tid)) {
        ignoredRows++;
        continue;
      }

      matchedRows++;

      const uniqueId = columns.uniqueId >= 0
        ? String(row[columns.uniqueId] ?? "").trim()
        : "";

      const timestamp = columns.timestamp >= 0
        ? parseTimestamp(row[columns.timestamp], uploadedAt)
        : uploadedAt;

      const record = {
        tid,
        status,
        uniqueId,
        timestamp,
        rowNumber: i + 1
      };

      const previous = latestByTid.get(tid);

      if (
        !previous ||
        timestamp.getTime() > previous.timestamp.getTime() ||
        (
          timestamp.getTime() === previous.timestamp.getTime() &&
          i + 1 > previous.rowNumber
        )
      ) {
        latestByTid.set(tid, record);
      }
    }

    if (latestByTid.size === 0) {
      throw new Error(
        "Tidak ada TID master yang cocok dengan data realtime."
      );
    }

    const finalRows = Array.from(latestByTid.values());

    const okCount = finalRows.filter(
      row => row.status === "OK"
    ).length;

    const notOkCount = finalRows.filter(
      row => row.status === "NOT OK"
    ).length;

    // Transaksi penggantian realtime
    await client.query("BEGIN");
    transactionStarted = true;

    await client.query("DELETE FROM realtime_current");

    for (const row of finalRows) {
      await client.query(
        `INSERT INTO realtime_current
          (tid, unique_id, status_check, source_timestamp,
           upload_id, row_number, created_at)
         VALUES ($1, $2, $3, $4, $5, $6, NOW())`,
        [
          row.tid,
          row.uniqueId,
          row.status,
          row.timestamp,
          uploadId,
          row.rowNumber
        ]
      );
    }

    await client.query(
      `UPDATE upload_history
       SET process_status = 'SUCCESS',
           total_rows = $1,
           matched_rows = $2,
           matched_tid_count = $3,
           ok_count = $4,
           not_ok_count = $5,
           ignored_rows = $6,
           error_message = NULL
       WHERE id = $7`,
      [
        totalRows,
        matchedRows,
        finalRows.length,
        okCount,
        notOkCount,
        ignoredRows,
        uploadId
      ]
    );

    await client.query("COMMIT");
    transactionStarted = false;

    return json({
      success: true,
      message: "Upload realtime berhasil.",
      data: {
        upload_id: uploadId,
        filename,
        total_rows: totalRows,
        matched_rows: matchedRows,
        matched_tid_count: finalRows.length,
        ok_count: okCount,
        not_ok_count: notOkCount,
        ignored_rows: ignoredRows
      }
    });

  } catch (error) {
    if (client && transactionStarted) {
      await client.query("ROLLBACK").catch(() => {});
    }

    if (uploadId !== null) {
      await queryDatabase(
        env,
        `UPDATE upload_history
         SET process_status = 'FAILED',
             error_message = $1
         WHERE id = $2`,
        [String(error.message).slice(0, 2000), uploadId]
      ).catch(() => {});
    }

    return json({
      success: false,
      message: "Upload gagal. Data realtime sebelumnya tetap dipertahankan.",
      error: error.message
    }, 400);

  } finally {
    if (client) {
      await client.end().catch(() => {});
    }
  }
}
// =====================================================
// AUTOMATIC NATARU SYNC
// =====================================================

const NATARU_SOURCE_URL = "https://jms.my.id/report/nataru/";

function parseNataruTimestamp(value) {
  if (value instanceof Date && !isNaN(value.getTime())) {
    return value;
  }

  // Format sumber: YYYY-MM-DD HH:mm:ss (WIB)
  const match = String(value ?? "").trim().match(
    /^(\d{4})-(\d{2})-(\d{2})[ T](\d{2}):(\d{2}):(\d{2})$/
  );

  if (!match) {
    throw new Error(`Format TIMESTAMP Nataru tidak valid: ${value}`);
  }

  const [, y, mo, d, h, mi, s] = match;
  const year = Number(y);
  const month = Number(mo);
  const day = Number(d);
  const hour = Number(h);
  const minute = Number(mi);
  const second = Number(s);

  if (
    month < 1 || month > 12 ||
    day < 1 || day > 31 ||
    hour > 23 || minute > 59 || second > 59
  ) {
    throw new Error(`TIMESTAMP Nataru tidak valid: ${value}`);
  }

  // WIB = UTC+7. PostgreSQL menyimpan waktu sebagai UTC.
  const date = new Date(Date.UTC(
    year, month - 1, day, hour - 7, minute, second
  ));

  if (
    date.getUTCFullYear() !== year ||
    date.getUTCMonth() !== month - 1 ||
    date.getUTCDate() !== day
  ) {
    throw new Error(`Tanggal Nataru tidak valid: ${value}`);
  }

  return date;
}

async function findLatestNataruFile() {
  const response = await fetch(NATARU_SOURCE_URL, {
    headers: {
      "User-Agent": "Monitoring-Standby/1.0"
    }
  });

  if (!response.ok) {
    throw new Error(
      `Gagal membaca folder Nataru. HTTP ${response.status}`
    );
  }

  const html = await response.text();

  const regex =
    /href=["']([^"']*REPORT_NATARU_(\d{8})_(\d{6})\.xlsx)["']/gi;

  const files = [];
  let match;

  while ((match = regex.exec(html)) !== null) {
    const filename = match[1].split("/").pop();

    files.push({
      filename,
      timestamp: `${match[2]}_${match[3]}`,
      url: new URL(match[1], NATARU_SOURCE_URL).href
    });
  }

  if (files.length === 0) {
    throw new Error(
      "Tidak menemukan file REPORT_NATARU di folder JMS."
    );
  }

  files.sort((a, b) =>
    b.timestamp.localeCompare(a.timestamp)
  );

  return files[0];
}

function readNataruExcel(buffer) {
  const workbook = XLSX.read(buffer, {
    type: "array",
    cellDates: false
  });

  if (!workbook.SheetNames.length) {
    throw new Error("Sheet laporan Nataru tidak ditemukan.");
  }

  const sheet = workbook.Sheets[workbook.SheetNames[0]];

  const rows = XLSX.utils.sheet_to_json(sheet, {
    header: 1,
    defval: null,
    raw: true
  });

  // Alias nama header JMS ke nama kolom internal
  const headerAliases = {
    JOBID: [
      "JOBID",
      "JOBIDUNIQUEID",
      "UNIQUEID",
      "JOBNUMBER"
    ],
    TID: [
      "TID",
      "TERMINALID"
    ],
    TIMESTAMP: [
      "TIMESTAMP",
      "JOBTIMESTAMP",
      "CREATEDDATE",
      "CREATEDAT"
    ],
    KATEGORI: [
      "KATEGORI",
      "CATEGORY"
    ],
    PRIORITY: [
      "PRIORITY"
    ],
    JOBSTATUS: [
      "JOBSTATUS",
      "STATUSJOB"
    ],
    KAWASAN: [
      "KAWASAN",
      "AREA"
    ],
    WILAYAH: [
      "WILAYAH",
      "REGION"
    ],
    TOGROUP: [
      "TOGROUP",
      "GROUP",
      "TECHNICIANGROUP"
    ],
    SLAHOURS: [
      "SLAHOURS",
      "SLA",
      "SLAHOUR"
    ],
    ISOVERDUE: [
      "ISOVERDUE",
      "OVERDUE"
    ]
  };

  const required = Object.keys(headerAliases);

  let headerIndex = -1;
  let columns = {};

  // Cari baris header pada 30 baris pertama
  for (let i = 0; i < Math.min(rows.length, 30); i++) {
    const headers = rows[i].map(value => normalize(value ?? ""));

    const mappedColumns = {};

    for (const field of required) {
      const aliases = headerAliases[field];

      const index = headers.findIndex(header =>
        aliases.includes(header)
      );

      if (index >= 0) {
        mappedColumns[field] = index;
      }
    }

    if (required.every(field =>
      mappedColumns[field] !== undefined
    )) {
      headerIndex = i;
      columns = mappedColumns;
      break;
    }
  }

  if (headerIndex < 0) {
    throw new Error(
      "Struktur kolom Excel Nataru tidak sesuai. " +
      "Header wajib yang belum ditemukan: " +
      required.join(", ")
    );
  }

  const records = [];
  const latestByJob = new Map();

  let totalRows = 0;

  for (let i = headerIndex + 1; i < rows.length; i++) {
    const row = rows[i];

    if (!row || row.every(v =>
      v === null || v === undefined || v === ""
    )) {
      continue;
    }

    totalRows++;

    const jobId = String(
      row[columns.JOBID] ?? ""
    ).trim();

    const tid = normalizeTID(row[columns.TID]);

    if (!jobId || !tid) {
      throw new Error(
        `JOB_ID atau TID kosong pada baris ${i + 1}.`
      );
    }

    const timestamp = parseNataruTimestamp(
      row[columns.TIMESTAMP]
    );

    const priorityValue = row[columns.PRIORITY];

    const priority =
      priorityValue === null || priorityValue === ""
        ? null
        : Number(priorityValue);

    if (
      priority !== null &&
      ![1, 2, 3].includes(priority)
    ) {
      throw new Error(
        `PRIORITY tidak valid pada baris ${i + 1}.`
      );
    }

    const slaHours = Number(row[columns.SLAHOURS]);

    if (!Number.isFinite(slaHours) || slaHours < 0) {
      throw new Error(
        `SLA_HOURS tidak valid pada baris ${i + 1}.`
      );
    }

    const record = {
      jobId,
      tid,
      timestamp,
      kategori: String(
        row[columns.KATEGORI] ?? ""
      ).trim(),
      priority,
      jobStatus: String(
        row[columns.JOBSTATUS] ?? ""
      ).trim(),
      kawasan: String(
        row[columns.KAWASAN] ?? ""
      ).trim(),
      wilayah: String(
        row[columns.WILAYAH] ?? ""
      ).trim(),
      toGroup: String(
        row[columns.TOGROUP] ?? ""
      ).trim(),
      slaHours,
      isOverdue: String(
        row[columns.ISOVERDUE] ?? ""
      ).trim().toUpperCase(),
      rowNumber: i + 1
    };

    const previous = latestByJob.get(jobId);

    if (
      !previous ||
      timestamp.getTime() > previous.timestamp.getTime() ||
      (
        timestamp.getTime() === previous.timestamp.getTime() &&
        record.rowNumber > previous.rowNumber
      )
    ) {
      latestByJob.set(jobId, record);
    }
  }

  if (totalRows === 0) {
    throw new Error(
      "Laporan Nataru kosong. Data lama tidak akan dihapus."
    );
  }

  return {
    totalRows,
    records: Array.from(latestByJob.values())
  };
}

async function syncNataru(env) {
  let historyId = null;
  let client = null;
  let transactionStarted = false;

  try {
    const latestFile = await findLatestNataruFile();

    const previous = await queryDatabase(
      env,
      `SELECT filename
       FROM nataru_sync_history
       WHERE process_status IN ('SUCCESS', 'NO_MATCH')
       ORDER BY synced_at DESC, id DESC
       LIMIT 1`
    );

    // Catat waktu pemeriksaan meskipun file tidak berubah.
if (previous.rows[0]?.filename === latestFile.filename) {
  await queryDatabase(
    env,
    `UPDATE nataru_sync_history
     SET last_checked_at = NOW()
     WHERE id = (
       SELECT id
       FROM nataru_sync_history
       WHERE filename = $1
         AND process_status IN ('SUCCESS', 'NO_MATCH')
       ORDER BY synced_at DESC, id DESC
       LIMIT 1
     )`,
    [latestFile.filename]
  );

  return {
    success: true,
    skipped: true,
    message: "Laporan Nataru belum berubah.",
    filename: latestFile.filename
  };
}

    const download = await fetch(latestFile.url);

    if (!download.ok) {
      throw new Error(
        `Gagal mengunduh Excel. HTTP ${download.status}`
      );
    }

    const buffer = await download.arrayBuffer();

    const parsed = readNataruExcel(buffer);

    const history = await queryDatabase(
      env,
     `INSERT INTO nataru_sync_history
  (filename, process_status, total_rows, last_checked_at)
 VALUES ($1, 'PROCESSING', $2, NOW())
 RETURNING id`,
      [latestFile.filename, parsed.totalRows]
    );

    historyId = history.rows[0].id;

    client = new Client({
      connectionString: env.HYPERDRIVE.connectionString
    });

    await client.connect();

    const masterResult = await client.query(
      `SELECT tid
       FROM master_merchants
       WHERE is_active = true`
    );

    const masterTids = new Set(
      masterResult.rows.map(row => normalizeTID(row.tid))
    );

    const matched = parsed.records.filter(
      row => masterTids.has(row.tid)
    );

    const ignoredRows = parsed.records.length - matched.length;
    // Jika tidak ada JOB yang cocok, pertahankan snapshot sebelumnya.
if (matched.length === 0) {
  await queryDatabase(
    env,
    `UPDATE nataru_sync_history
     SET process_status = 'NO_MATCH',
         matched_jobs = 0,
         ignored_rows = $1,
         synced_at = NOW()
     WHERE id = $2`,
    [ignoredRows, historyId]
  );

  return {
    success: true,
    no_match: true,
    message: "Tidak ada JOB yang cocok dengan master merchant. Data aktif sebelumnya dipertahankan.",
    filename: latestFile.filename,
    total_rows: parsed.totalRows,
    matched_jobs: 0,
    ignored_rows: ignoredRows
  };
}

    // Hitung SLA deadline dari timestamp sumber + SLA_HOURS.
    for (const row of matched) {
      row.slaDueAt = new Date(
        row.timestamp.getTime() + row.slaHours * 60 * 60 * 1000
      );
    }

    await client.query("BEGIN");
    transactionStarted = true;

    // Snapshot: data lama diganti hanya setelah Excel valid.
    await client.query("DELETE FROM nataru_jobs_current");

    for (const row of matched) {
      await client.query(
        `INSERT INTO nataru_jobs_current (
          job_id, tid, timestamp_source, kategori, priority,
          job_status, kawasan, wilayah, to_group, sla_hours,
          is_overdue_source, sla_due_at, source_filename, synced_at
        ) VALUES (
          $1, $2, $3, $4, $5,
          $6, $7, $8, $9, $10,
          $11, $12, $13, NOW()
        )`,
        [
          row.jobId,
          row.tid,
          row.timestamp,
          row.kategori,
          row.priority,
          row.jobStatus,
          row.kawasan,
          row.wilayah,
          row.toGroup,
          row.slaHours,
          row.isOverdue,
          row.slaDueAt,
          latestFile.filename
        ]
      );
    }

    await client.query(
      `UPDATE nataru_sync_history
       SET process_status = 'SUCCESS',
           matched_jobs = $1,
           ignored_rows = $2,
           synced_at = NOW()
       WHERE id = $3`,
      [matched.length, ignoredRows, historyId]
    );

    await client.query("COMMIT");
    transactionStarted = false;

    return {
      success: true,
      filename: latestFile.filename,
      total_rows: parsed.totalRows,
      matched_jobs: matched.length,
      ignored_rows: ignoredRows
    };

  } catch (error) {
    if (client && transactionStarted) {
      await client.query("ROLLBACK").catch(() => {});
    }

    if (historyId !== null) {
      await queryDatabase(
        env,
        `UPDATE nataru_sync_history
         SET process_status = 'FAILED',
             error_message = $1,
             synced_at = NOW()
         WHERE id = $2`,
        [String(error.message).slice(0, 2000), historyId]
      ).catch(() => {});
    }

    console.error("Nataru sync error:", error.message);

    return {
      success: false,
      error: error.message
    };

  } finally {
    if (client) {
      await client.end().catch(() => {});
    }
  }
}
// =====================================================
// UPLOAD HISTORY
// =====================================================

async function getUploadHistory(request, env, url) {
  const session = await validateAdminSession(request, env);

  if (!session) {
    return json({
      success: false,
      error: "Akses ditolak. Sesi admin tidak valid."
    }, 401);
  }

  const limit = Math.min(
    Math.max(Number(url.searchParams.get("limit")) || 20, 1),
    100
  );

  const offset = Math.max(
    Number(url.searchParams.get("offset")) || 0,
    0
  );

  try {
    const result = await queryDatabase(
      env,
      `SELECT
         id,
         filename,
         uploaded_at,
         process_status,
         total_rows,
         matched_rows,
         matched_tid_count,
         ok_count,
         not_ok_count,
         ignored_rows,
         error_message
       FROM upload_history
       ORDER BY uploaded_at DESC, id DESC
       LIMIT $1 OFFSET $2`,
      [limit, offset]
    );

    const countResult = await queryDatabase(
      env,
      `SELECT COUNT(*) AS total
       FROM upload_history`
    );

    return json({
      success: true,
      data: result.rows,
      pagination: {
        total: Number(countResult.rows[0].total),
        limit,
        offset,
        has_more:
          offset + result.rows.length <
          Number(countResult.rows[0].total)
      }
    });

  } catch (error) {
    console.error("Upload history error:", error.message);

    return json({
      success: false,
      error: "Gagal mengambil riwayat upload."
    }, 500);
  }
}

// =====================================================
// MAIN ROUTER
// =====================================================
async function hashTechnicianPassword(password) {
  const encoder = new TextEncoder();
  const salt = crypto.getRandomValues(new Uint8Array(16));

  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(password),
    "PBKDF2",
    false,
    ["deriveBits"]
  );

  const iterations = 100000;

  const bits = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      salt,
      iterations,
      hash: "SHA-256"
    },
    key,
    256
  );

  const toHex = (bytes) =>
    Array.from(bytes)
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("");

  return `pbkdf2$${iterations}$${toHex(salt)}$${toHex(
    new Uint8Array(bits)
  )}`;
}

// MEMBUAT AKUN TEKNISI
async function createTechnician(request, env) {
  const admin = await validateAdminSession(request, env);

  if (!admin) {
    return json({
      success: false,
      error: "Sesi Admin tidak valid."
    }, 401);
  }

  let body;

  try {
    body = await request.json();
  } catch {
    return json({
      success: false,
      error: "Format JSON tidak valid."
    }, 400);
  }

  const employeeId = String(body.employee_id || "").trim();
  const fullName = String(body.full_name || "").trim();
  const phone = String(body.phone || "").trim();

  if (!employeeId || !fullName || !phone) {
    return json({
      success: false,
      error: "ID karyawan, nama lengkap, dan nomor HP wajib diisi."
    }, 400);
  }

  if (employeeId.length > 50 || fullName.length > 150 || phone.length > 20) {
    return json({
      success: false,
      error: "Panjang data melebihi batas."
    }, 400);
  }

  try {
    const passwordHash = await hashTechnicianPassword(fullName);

    const result = await queryDatabase(
      env,
      `INSERT INTO technicians (
         employee_id,
         full_name,
         phone,
         password_hash,
         must_change_password,
         is_active
       )
       VALUES ($1, $2, $3, $4, TRUE, TRUE)
       RETURNING id, employee_id, full_name, phone, is_active, created_at`,
      [employeeId, fullName, phone, passwordHash]
    );

    return json({
      success: true,
      message: "Akun teknisi berhasil dibuat.",
      data: result.rows[0]
    });

  } catch (error) {
    if (error.code === "23505") {
      return json({
        success: false,
        error: "ID karyawan atau nomor HP sudah terdaftar."
      }, 409);
    }

    throw error;
  }
}

// DAFTAR AKUN TEKNISI
async function getTechnicians(request, env) {
  const admin = await validateAdminSession(request, env);

  if (!admin) {
    return json({
      success: false,
      error: "Sesi Admin tidak valid."
    }, 401);
  }

  const result = await queryDatabase(
    env,
    `SELECT
       t.id,
       t.employee_id,
       t.full_name,
       t.phone,
       t.must_change_password,
       t.is_active,
       t.created_at,
       (
         SELECT COUNT(*)
         FROM technician_sessions s
         WHERE s.technician_id = t.id
           AND s.revoked_at IS NULL
           AND s.expires_at > NOW()
       ) AS active_sessions
     FROM technicians t
     ORDER BY t.full_name ASC`
  );

  return json({
    success: true,
    count: result.rowCount,
    data: result.rows
  });
}

// AKTIFKAN / NONAKTIFKAN AKUN TEKNISI
async function updateTechnicianStatus(request, env, id) {
  const admin = await validateAdminSession(request, env);

  if (!admin) {
    return json({
      success: false,
      error: "Sesi Admin tidak valid."
    }, 401);
  }

  const technicianId = Number(id);

  if (!Number.isSafeInteger(technicianId) || technicianId <= 0) {
    return json({
      success: false,
      error: "ID teknisi tidak valid."
    }, 400);
  }

  let body;

  try {
    body = await request.json();
  } catch {
    return json({
      success: false,
      error: "Format JSON tidak valid."
    }, 400);
  }

  if (typeof body.is_active !== "boolean") {
    return json({
      success: false,
      error: "is_active harus bernilai true atau false."
    }, 400);
  }

  const result = await queryDatabase(
    env,
    `UPDATE technicians
     SET is_active = $1,
         updated_at = NOW()
     WHERE id = $2
     RETURNING id, employee_id, full_name, phone, is_active`,
    [body.is_active, technicianId]
  );

  if (result.rowCount === 0) {
    return json({
      success: false,
      error: "Akun teknisi tidak ditemukan."
    }, 404);
  }

  // Jika akun dinonaktifkan, cabut seluruh sesi
  // dan nonaktifkan seluruh perangkatnya.
  if (!body.is_active) {
    await queryDatabase(
      env,
      `UPDATE technician_sessions
       SET revoked_at = NOW()
       WHERE technician_id = $1
         AND revoked_at IS NULL`,
      [technicianId]
    );

    await queryDatabase(
      env,
      `UPDATE technician_devices
       SET is_active = FALSE,
           updated_at = NOW()
       WHERE technician_id = $1`,
      [technicianId]
    );
  }

  return json({
    success: true,
    message: body.is_active
      ? "Akun teknisi berhasil diaktifkan."
      : "Akun teknisi dinonaktifkan. Seluruh sesi login telah dicabut.",
    data: result.rows[0]
  });
}

// =============================================
// TECHNICIAN AUTHENTICATION
// =============================================

async function verifyTechnicianPassword(password, storedHash) {
  try {
    const parts = storedHash.split("$");

    if (parts.length !== 4 || parts[0] !== "pbkdf2") {
      return false;
    }

    const iterations = Number(parts[1]);
    const saltHex = parts[2];
    const expectedHex = parts[3];

    if (
      !Number.isInteger(iterations) ||
      iterations < 1 ||
      iterations > 100000
    ) {
      return false;
    }

    const hexToBytes = (hex) =>
      new Uint8Array(
        hex.match(/.{1,2}/g).map((byte) => parseInt(byte, 16))
      );

    const encoder = new TextEncoder();

    const key = await crypto.subtle.importKey(
      "raw",
      encoder.encode(password),
      "PBKDF2",
      false,
      ["deriveBits"]
    );

    const bits = await crypto.subtle.deriveBits(
      {
        name: "PBKDF2",
        salt: hexToBytes(saltHex),
        iterations,
        hash: "SHA-256"
      },
      key,
      256
    );

    const actual = Array.from(new Uint8Array(bits))
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("");

    return actual === expectedHex;
  } catch {
    return false;
  }
}

async function technicianTokenHash(token) {
  const data = new TextEncoder().encode(token);
  const digest = await crypto.subtle.digest("SHA-256", data);

  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

async function technicianLogin(request, env) {
  let body;

  try {
    body = await request.json();
  } catch {
    return json({
      success: false,
      error: "Format JSON tidak valid."
    }, 400);
  }

  const phone = String(body.phone || "").trim();
  const password = String(body.password || "");
  const pin = String(body.pin || "").trim();
  const deviceName = String(
    body.device_name || "Perangkat Teknisi"
  ).trim();

  if (!phone || !password) {
    return json({
      success: false,
      error: "Nomor HP dan password wajib diisi."
    }, 400);
  }

  if (!/^08\d{8,13}$/.test(phone)) {
    return json({
      success: false,
      error: "Format nomor HP tidak valid."
    }, 400);
  }

  // BATAS 5 PERCOBAAN GAGAL DALAM 15 MENIT
  const attempts = await queryDatabase(
    env,
    `SELECT COUNT(*) AS total
     FROM technician_login_attempts
     WHERE phone = $1
       AND is_success = FALSE
       AND attempted_at > NOW() - INTERVAL '15 minutes'`,
    [phone]
  );

  if (Number(attempts.rows[0].total) >= 5) {
    return json({
      success: false,
      error: "Terlalu banyak percobaan login. Silakan coba lagi setelah 15 menit."
    }, 429);
  }

  const result = await queryDatabase(
    env,
    `SELECT
       id,
       employee_id,
       full_name,
       phone,
       password_hash,
       must_change_password,
       is_active
     FROM technicians
     WHERE phone = $1
     LIMIT 1`,
    [phone]
  );

  const technician = result.rows[0] || null;

  let passwordValid = false;

  if (technician && technician.is_active) {
    passwordValid = await verifyTechnicianPassword(
      password,
      technician.password_hash
    );
  }

  // PIN HANYA DIPERLUKAN PADA AKTIVASI PERTAMA
  const pinValid = technician &&
    !technician.must_change_password
      ? true
      : /^\d{4}$/.test(pin) && pin === phone.slice(-4);

  if (
    !technician ||
    !technician.is_active ||
    !passwordValid ||
    !pinValid
  ) {
    await queryDatabase(
      env,
      `INSERT INTO technician_login_attempts (
         phone,
         ip_address,
         is_success
       )
       VALUES ($1, $2, FALSE)`,
      [phone, getClientIP(request)]
    );

    return json({
      success: false,
      error: "Nomor HP, password, atau PIN salah."
    }, 401);
  }

  // CATAT LOGIN BERHASIL
  await queryDatabase(
    env,
    `INSERT INTO technician_login_attempts (
       phone,
       ip_address,
       is_success
     )
     VALUES ($1, $2, TRUE)`,
    [phone, getClientIP(request)]
  );

  const randomBytes = crypto.getRandomValues(
    new Uint8Array(32)
  );

  const token = Array.from(randomBytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");

  const tokenHash = await technicianTokenHash(token);

  const session = await queryDatabase(
    env,
    `INSERT INTO technician_sessions (
       technician_id,
       token_hash,
       device_name,
       expires_at
     )
     VALUES ($1, $2, $3, NOW() + INTERVAL '8 hours')
     RETURNING id, expires_at`,
    [
      technician.id,
      tokenHash,
      deviceName.slice(0, 150)
    ]
  );

  return json({
    success: true,
    message: "Login teknisi berhasil.",
    token,
    expires_at: session.rows[0].expires_at,
    must_change_password: technician.must_change_password,
    technician: {
      id: technician.id,
      employee_id: technician.employee_id,
      full_name: technician.full_name,
      phone: technician.phone
    }
  });
}
// GANTI PASSWORD TEKNISI
async function changeTechnicianPassword(request, env) {
  const authHeader = request.headers.get("Authorization") || "";
  const token = authHeader.startsWith("Bearer ")
    ? authHeader.slice(7).trim()
    : "";

  if (!token) {
    return json({
      success: false,
      error: "Token teknisi tidak ditemukan."
    }, 401);
  }

  const tokenHash = await technicianTokenHash(token);

  const sessionResult = await queryDatabase(
    env,
    `SELECT
       s.id AS session_id,
       t.id AS technician_id,
       t.must_change_password,
       t.is_active
     FROM technician_sessions s
     JOIN technicians t ON t.id = s.technician_id
     WHERE s.token_hash = $1
       AND s.revoked_at IS NULL
       AND s.expires_at > NOW()
     LIMIT 1`,
    [tokenHash]
  );

  if (
    sessionResult.rowCount === 0 ||
    !sessionResult.rows[0].is_active
  ) {
    return json({
      success: false,
      error: "Sesi teknisi tidak valid atau sudah kedaluwarsa."
    }, 401);
  }

  let body;

  try {
    body = await request.json();
  } catch {
    return json({
      success: false,
      error: "Format JSON tidak valid."
    }, 400);
  }

  const newPassword = String(body.new_password || "");

  if (newPassword.length < 8 || newPassword.length > 128) {
    return json({
      success: false,
      error: "Password baru harus terdiri dari 8 sampai 128 karakter."
    }, 400);
  }

  const newHash = await hashTechnicianPassword(newPassword);
  const technicianId = sessionResult.rows[0].technician_id;

  await queryDatabase(
    env,
    `UPDATE technicians
     SET password_hash = $1,
         must_change_password = FALSE,
         updated_at = NOW()
     WHERE id = $2`,
    [newHash, technicianId]
  );

  return json({
    success: true,
    message: "Password berhasil diperbarui."
  });
}

// =============================================
// TECHNICIAN SESSION
// =============================================

async function getTechnicianSession(request, env) {
  const authHeader = request.headers.get("Authorization") || "";
  const token = authHeader.startsWith("Bearer ")
    ? authHeader.slice(7).trim()
    : "";

  if (!token) {
    return null;
  }

  const tokenHash = await technicianTokenHash(token);

  const result = await queryDatabase(
    env,
    `SELECT
       s.id AS session_id,
       s.expires_at,
       s.device_name,
       t.id AS technician_id,
       t.employee_id,
       t.full_name,
       t.phone,
       t.must_change_password,
       t.is_active
     FROM technician_sessions s
     JOIN technicians t ON t.id = s.technician_id
     WHERE s.token_hash = $1
       AND s.revoked_at IS NULL
       AND s.expires_at > NOW()
       AND t.is_active = TRUE
     LIMIT 1`,
    [tokenHash]
  );

  return result.rows[0] || null;
}

// CEK SESI TEKNISI
async function checkTechnicianSession(request, env) {
  const session = await getTechnicianSession(request, env);

  if (!session) {
    return json({
      success: false,
      authenticated: false,
      error: "Sesi teknisi tidak valid atau sudah berakhir."
    }, 401);
  }

  return json({
    success: true,
    authenticated: true,
    must_change_password: session.must_change_password,
    expires_at: session.expires_at,
    device_name: session.device_name,
    technician: {
      id: session.technician_id,
      employee_id: session.employee_id,
      full_name: session.full_name,
      phone: session.phone
    }
  });
}

// LOGOUT SATU PERANGKAT
async function technicianLogout(request, env) {
  const session = await getTechnicianSession(request, env);

  if (!session) {
    return json({
      success: false,
      error: "Sesi teknisi tidak valid atau sudah berakhir."
    }, 401);
  }

  await queryDatabase(
    env,
    `UPDATE technician_sessions
     SET revoked_at = NOW()
     WHERE id = $1
       AND revoked_at IS NULL`,
    [session.session_id]
  );

  await queryDatabase(
    env,
    `UPDATE technician_devices
     SET is_active = FALSE,
         updated_at = NOW()
     WHERE session_id = $1`,
    [session.session_id]
  );

  return json({
    success: true,
    message: "Logout berhasil. Sesi perangkat ini telah berakhir."
  });
}

export default {
   async scheduled(controller, env, ctx) {
    ctx.waitUntil(
      syncNataru(env).then(result => {
        console.log("Nataru scheduled sync:", result);
      })
    );
  },
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method;

    // -----------------------------------------------
    // TECHNICIAN LOGIN
    // -----------------------------------------------

    if (
      path === "/api/technician/login" &&
      method === "POST"
    ) {
      return await technicianLogin(request, env);
    }

    if (
      path === "/api/technician/change-password" &&
      method === "POST"
    ) {
      return await changeTechnicianPassword(request, env);
    }

    if (
      path === "/api/technician/session" &&
      method === "GET"
    ) {
      return await checkTechnicianSession(request, env);
    }

    if (
      path === "/api/technician/logout" &&
      method === "POST"
    ) {
      return await technicianLogout(request, env);
    }

    if (
  path === "/api/technician/register-device" &&
  method === "POST"
) {
  return await registerTechnicianDevice(request, env);
}

    if (method === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers: {
          ...corsHeaders,
          "Access-Control-Max-Age": "86400"
        }
      });
    }

    try {

      // -----------------------------------------------
      // ADMIN AUTHENTICATION
      // -----------------------------------------------

      if (
        path === "/api/admin/login" &&
        method === "POST"
      ) {
        return await adminLogin(request, env);
      }

      if (
        path === "/api/admin/session" &&
        method === "GET"
      ) {
        return await checkAdminSession(request, env);
      }

      if (
        path === "/api/admin/logout" &&
        method === "POST"
      ) {
        return await adminLogout(request, env);
      }

      // -----------------------------------------------
      // PROTECTED ADMIN ENDPOINTS
      // -----------------------------------------------

      // -----------------------------------------------
      // TECHNICIAN ACCOUNT MANAGEMENT
      // -----------------------------------------------

      if (
        path === "/api/admin/technicians" &&
        method === "POST"
      ) {
        return await createTechnician(request, env);
      }

      if (
        path === "/api/admin/technicians" &&
        method === "GET"
      ) {
        return await getTechnicians(request, env);
      }

      const technicianStatusMatch = path.match(
        /^\/api\/admin\/technicians\/(\d+)\/status$/
      );

      if (
        technicianStatusMatch &&
        method === "PATCH"
      ) {
        return await updateTechnicianStatus(
          request,
          env,
          technicianStatusMatch[1]
        );
      }

      if (
        path === "/api/admin/upload" &&
        method === "POST"
      ) {
        return await processUpload(request, env);
      }

      if (
        path === "/api/admin/upload-history" &&
        method === "GET"
      ) {
        return await getUploadHistory(request, env, url);
      }

      // -----------------------------------------------
      // TEST DATABASE
      // -----------------------------------------------

      if (path === "/api/test-db" && method === "GET") {
        const result = await queryDatabase(
          env,
          `SELECT
             current_database() AS database_name,
             COUNT(*) AS total_master
           FROM master_merchants
           WHERE is_active = true`
        );

        return json({
          success: true,
          message: "Koneksi Neon berhasil!",
          database: result.rows[0].database_name,
          total_master: Number(result.rows[0].total_master)
        });
      }

      // -----------------------------------------------
      // DASHBOARD SUMMARY
      // -----------------------------------------------

      if (path === "/api/dashboard" && method === "GET") {
        const result = await queryDatabase(
          env,
          `SELECT
            (SELECT COUNT(*) FROM master_merchants
             WHERE is_active = true) AS total_master,
            COUNT(*) FILTER (
              WHERE rc.status_check = 'OK'
            ) AS ok_count,
            COUNT(*) FILTER (
              WHERE rc.status_check = 'NOT OK'
            ) AS not_ok_count,
            (SELECT uploaded_at FROM upload_history
             WHERE process_status = 'SUCCESS'
             ORDER BY uploaded_at DESC, id DESC
             LIMIT 1) AS last_upload_time,
            (SELECT filename FROM upload_history
             WHERE process_status = 'SUCCESS'
             ORDER BY uploaded_at DESC, id DESC
             LIMIT 1) AS last_filename
          FROM realtime_current rc
          JOIN master_merchants mm
            ON mm.tid = rc.tid
           AND mm.is_active = true`
        );

        const row = result.rows[0];

        return json({
          success: true,
          data: {
            total_master: Number(row.total_master),
            ok_count: Number(row.ok_count),
            not_ok_count: Number(row.not_ok_count),
            last_upload_time: row.last_upload_time,
            last_filename: row.last_filename
          }
        });
      }
// -----------------------------------------------
      // NATARU JOB MONITORING
      // -----------------------------------------------
// MANUAL SYNC NATARU (ADMIN ONLY)
if (
  url.pathname === "/api/admin/nataru-sync" &&
  request.method === "POST"
) {
  const session = await validateAdminSession(request, env);

  if (!session) {
    return json({
      success: false,
      error: "Sinkronisasi ditolak. Sesi admin tidak valid atau sudah kedaluwarsa."
    }, 401);
  }

  const result = await syncNataru(env);

  return json(result, result.success ? 200 : 502);
}
      if (
  path === "/api/monitoring/nataru" &&
  method === "GET"
) {
  const search = (
    url.searchParams.get("search") || ""
  ).trim();

  // Ambil daftar JOB Nataru yang cocok dengan master merchant
  const result = await queryDatabase(
    env,
    `SELECT
       nj.job_id,
       nj.tid,
       nj.timestamp_source,
       nj.kategori,
       nj.priority,
       nj.job_status,
       nj.kawasan,
       nj.wilayah,
       nj.to_group,
       nj.sla_hours,
       nj.is_overdue_source,
       nj.sla_due_at,
       nj.source_filename,
       nj.synced_at,
       mm.merchant_name,
       mm.address
     FROM nataru_jobs_current nj
     JOIN master_merchants mm
       ON mm.tid = nj.tid
      AND mm.is_active = true
     WHERE
       $1 = ''
       OR nj.job_id ILIKE '%' || $1 || '%'
       OR nj.tid ILIKE '%' || $1 || '%'
       OR mm.merchant_name ILIKE '%' || $1 || '%'
     ORDER BY nj.sla_due_at ASC, nj.job_id ASC`,
    [search]
  );

  // Ambil sinkronisasi terakhir yang berhasil,
  // termasuk jika tidak ada JOB yang cocok dengan master.
  const syncResult = await queryDatabase(
  env,
  `SELECT
     filename,
     synced_at,
     total_rows,
     matched_jobs,
     ignored_rows
   FROM nataru_sync_history
   WHERE process_status = 'SUCCESS'
   ORDER BY synced_at DESC, id DESC
   LIMIT 1`
);

const lastSync = syncResult.rows[0] || null;

const checkResult = await queryDatabase(
  env,
  `SELECT MAX(last_checked_at) AS last_checked_at
   FROM nataru_sync_history`
);

const lastCheckedAt =
  checkResult.rows[0]?.last_checked_at || null;
  return json({
  success: true,
  count: result.rowCount,
  data: result.rows,
  lastSync,
  lastCheckedAt
});
      }
      // -----------------------------------------------
      // NOT OK MONITORING
      // -----------------------------------------------

      if (
        path === "/api/monitoring/not-ok" &&
        method === "GET"
      ) {
        const search = (
          url.searchParams.get("search") || ""
        ).trim();

        const limit = Math.min(
          Math.max(
            Number(url.searchParams.get("limit")) || 100,
            1
          ),
          500
        );

        const offset = Math.max(
          Number(url.searchParams.get("offset")) || 0,
          0
        );

        const result = await queryDatabase(
          env,
          `SELECT
            mm.mid,
            mm.tid,
            mm.merchant_name,
            mm.address,
            rc.unique_id,
            rc.status_check,
            rc.source_timestamp
          FROM realtime_current rc
          JOIN master_merchants mm
            ON mm.tid = rc.tid
           AND mm.is_active = true
          WHERE rc.status_check = 'NOT OK'
            AND (
              $1 = ''
              OR mm.mid ILIKE '%' || $1 || '%'
              OR mm.tid ILIKE '%' || $1 || '%'
              OR mm.merchant_name ILIKE '%' || $1 || '%'
            )
          ORDER BY mm.merchant_name ASC
          LIMIT $2 OFFSET $3`,
          [search, limit, offset]
        );

        return json({
          success: true,
          count: result.rowCount,
          data: result.rows
        });
      }

      // -----------------------------------------------
      // UNKNOWN ROUTE
      // -----------------------------------------------

      return json({
        success: false,
        message: "Endpoint tidak ditemukan."
      }, 404);

    } catch (error) {
      console.error("API error:", error.message);

      return json({
        success: false,
        message: "Terjadi kesalahan pada API.",
        error: error.message
      }, 500);
    }
  }
};

export default {
   async scheduled(controller, env, ctx) {
    ctx.waitUntil(
      syncNataru(env).then(result => {
        console.log("Nataru scheduled sync:", result);
      })
    );
  },
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method;

    // -----------------------------------------------
    // TECHNICIAN LOGIN
    // -----------------------------------------------

    if (
      path === "/api/technician/login" &&
      method === "POST"
    ) {
      return await technicianLogin(request, env);
    }

    if (
      path === "/api/technician/change-password" &&
      method === "POST"
    ) {
      return await changeTechnicianPassword(request, env);
    }

    if (
      path === "/api/technician/session" &&
      method === "GET"
    ) {
      return await checkTechnicianSession(request, env);
    }

    if (
      path === "/api/technician/logout" &&
      method === "POST"
    ) {
      return await technicianLogout(request, env);
    }

    if (
  path === "/api/technician/device/register" &&
  method === "POST"
) {
  return await registerTechnicianDevice(request, env);
}

    if (method === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers: {
          ...corsHeaders,
          "Access-Control-Max-Age": "86400"
        }
      });
    }

    try {

      // -----------------------------------------------
      // ADMIN AUTHENTICATION
      // -----------------------------------------------

      if (
        path === "/api/admin/login" &&
        method === "POST"
      ) {
        return await adminLogin(request, env);
      }

      if (
        path === "/api/admin/session" &&
        method === "GET"
      ) {
        return await checkAdminSession(request, env);
      }

      if (
        path === "/api/admin/logout" &&
        method === "POST"
      ) {
        return await adminLogout(request, env);
      }

      // -----------------------------------------------
      // PROTECTED ADMIN ENDPOINTS
      // -----------------------------------------------

      // -----------------------------------------------
      // TECHNICIAN ACCOUNT MANAGEMENT
      // -----------------------------------------------

      if (
        path === "/api/admin/technicians" &&
        method === "POST"
      ) {
        return await createTechnician(request, env);
      }

      if (
        path === "/api/admin/technicians" &&
        method === "GET"
      ) {
        return await getTechnicians(request, env);
      }

      const technicianStatusMatch = path.match(
        /^\/api\/admin\/technicians\/(\d+)\/status$/
      );

      if (
        technicianStatusMatch &&
        method === "PATCH"
      ) {
        return await updateTechnicianStatus(
          request,
          env,
          technicianStatusMatch[1]
        );
      }

      if (
        path === "/api/admin/upload" &&
        method === "POST"
      ) {
        return await processUpload(request, env);
      }

      if (
        path === "/api/admin/upload-history" &&
        method === "GET"
      ) {
        return await getUploadHistory(request, env, url);
      }

      // -----------------------------------------------
      // TEST DATABASE
      // -----------------------------------------------

      if (path === "/api/test-db" && method === "GET") {
        const result = await queryDatabase(
          env,
          `SELECT
             current_database() AS database_name,
             COUNT(*) AS total_master
           FROM master_merchants
           WHERE is_active = true`
        );

        return json({
          success: true,
          message: "Koneksi Neon berhasil!",
          database: result.rows[0].database_name,
          total_master: Number(result.rows[0].total_master)
        });
      }

      // -----------------------------------------------
      // DASHBOARD SUMMARY
      // -----------------------------------------------

      if (path === "/api/dashboard" && method === "GET") {
        const result = await queryDatabase(
          env,
          `SELECT
            (SELECT COUNT(*) FROM master_merchants
             WHERE is_active = true) AS total_master,
            COUNT(*) FILTER (
              WHERE rc.status_check = 'OK'
            ) AS ok_count,
            COUNT(*) FILTER (
              WHERE rc.status_check = 'NOT OK'
            ) AS not_ok_count,
            (SELECT uploaded_at FROM upload_history
             WHERE process_status = 'SUCCESS'
             ORDER BY uploaded_at DESC, id DESC
             LIMIT 1) AS last_upload_time,
            (SELECT filename FROM upload_history
             WHERE process_status = 'SUCCESS'
             ORDER BY uploaded_at DESC, id DESC
             LIMIT 1) AS last_filename
          FROM realtime_current rc
          JOIN master_merchants mm
            ON mm.tid = rc.tid
           AND mm.is_active = true`
        );

        const row = result.rows[0];

        return json({
          success: true,
          data: {
            total_master: Number(row.total_master),
            ok_count: Number(row.ok_count),
            not_ok_count: Number(row.not_ok_count),
            last_upload_time: row.last_upload_time,
            last_filename: row.last_filename
          }
        });
      }
// -----------------------------------------------
      // NATARU JOB MONITORING
      // -----------------------------------------------
// MANUAL SYNC NATARU (ADMIN ONLY)
if (
  url.pathname === "/api/admin/nataru-sync" &&
  request.method === "POST"
) {
  const session = await validateAdminSession(request, env);

  if (!session) {
    return json({
      success: false,
      error: "Sinkronisasi ditolak. Sesi admin tidak valid atau sudah kedaluwarsa."
    }, 401);
  }

  const result = await syncNataru(env);

  return json(result, result.success ? 200 : 502);
}
      if (
  path === "/api/monitoring/nataru" &&
  method === "GET"
) {
  const search = (
    url.searchParams.get("search") || ""
  ).trim();

  // Ambil daftar JOB Nataru yang cocok dengan master merchant
  const result = await queryDatabase(
    env,
    `SELECT
       nj.job_id,
       nj.tid,
       nj.timestamp_source,
       nj.kategori,
       nj.priority,
       nj.job_status,
       nj.kawasan,
       nj.wilayah,
       nj.to_group,
       nj.sla_hours,
       nj.is_overdue_source,
       nj.sla_due_at,
       nj.source_filename,
       nj.synced_at,
       mm.merchant_name,
       mm.address
     FROM nataru_jobs_current nj
     JOIN master_merchants mm
       ON mm.tid = nj.tid
      AND mm.is_active = true
     WHERE
       $1 = ''
       OR nj.job_id ILIKE '%' || $1 || '%'
       OR nj.tid ILIKE '%' || $1 || '%'
       OR mm.merchant_name ILIKE '%' || $1 || '%'
     ORDER BY nj.sla_due_at ASC, nj.job_id ASC`,
    [search]
  );

  // Ambil sinkronisasi terakhir yang berhasil,
  // termasuk jika tidak ada JOB yang cocok dengan master.
  const syncResult = await queryDatabase(
  env,
  `SELECT
     filename,
     synced_at,
     total_rows,
     matched_jobs,
     ignored_rows
   FROM nataru_sync_history
   WHERE process_status = 'SUCCESS'
   ORDER BY synced_at DESC, id DESC
   LIMIT 1`
);

const lastSync = syncResult.rows[0] || null;

const checkResult = await queryDatabase(
  env,
  `SELECT MAX(last_checked_at) AS last_checked_at
   FROM nataru_sync_history`
);

const lastCheckedAt =
  checkResult.rows[0]?.last_checked_at || null;
  return json({
  success: true,
  count: result.rowCount,
  data: result.rows,
  lastSync,
  lastCheckedAt
});
      }
      // -----------------------------------------------
      // NOT OK MONITORING
      // -----------------------------------------------

      if (
        path === "/api/monitoring/not-ok" &&
        method === "GET"
      ) {
        const search = (
          url.searchParams.get("search") || ""
        ).trim();

        const limit = Math.min(
          Math.max(
            Number(url.searchParams.get("limit")) || 100,
            1
          ),
          500
        );

        const offset = Math.max(
          Number(url.searchParams.get("offset")) || 0,
          0
        );

        const result = await queryDatabase(
          env,
          `SELECT
            mm.mid,
            mm.tid,
            mm.merchant_name,
            mm.address,
            rc.unique_id,
            rc.status_check,
            rc.source_timestamp
          FROM realtime_current rc
          JOIN master_merchants mm
            ON mm.tid = rc.tid
           AND mm.is_active = true
          WHERE rc.status_check = 'NOT OK'
            AND (
              $1 = ''
              OR mm.mid ILIKE '%' || $1 || '%'
              OR mm.tid ILIKE '%' || $1 || '%'
              OR mm.merchant_name ILIKE '%' || $1 || '%'
            )
          ORDER BY mm.merchant_name ASC
          LIMIT $2 OFFSET $3`,
          [search, limit, offset]
        );

        return json({
          success: true,
          count: result.rowCount,
          data: result.rows
        });
      }

      // -----------------------------------------------
      // UNKNOWN ROUTE
      // -----------------------------------------------

      return json({
        success: false,
        message: "Endpoint tidak ditemukan."
      }, 404);

    } catch (error) {
      console.error("API error:", error.message);

      return json({
        success: false,
        message: "Terjadi kesalahan pada API.",
        error: error.message
      }, 500);
    }
  }
};
