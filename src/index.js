import { Client } from "pg";
import * as XLSX from "xlsx";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization"
};

function json(data, status = 200) {
  return Response.json(data, { status, headers: corsHeaders });
}

function normalize(value) {
  return String(value ?? "").trim().toUpperCase().replace(/[^A-Z0-9]/g, "");
}

function normalizeTID(value) {
  if (value === null || value === undefined) return "";
  return String(value).trim();
}

function parseTimestamp(value, fallback) {
  if (value === null || value === undefined || value === "") {
    return fallback;
  }

  if (value instanceof Date && !isNaN(value.getTime())) {
    return value;
  }

  // Format tanggal serial Excel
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

  // Format Indonesia: DD/MM/YYYY HH:mm:ss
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
      year, month - 1, day, hour, minute, second
    ));

    if (
      date.getUTCFullYear() !== year ||
      date.getUTCMonth() !== month - 1 ||
      date.getUTCDate() !== day ||
      hour > 23 || minute > 59 || second > 59
    ) {
      throw new Error(`TIMESTAMP tidak valid: ${value}`);
    }

    return date;
  }

  // Format tanggal standar lainnya
  const date = new Date(text);

  if (isNaN(date.getTime())) {
    throw new Error(`TIMESTAMP tidak valid: ${value}`);
  }

  return date;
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

async function processUpload(request, env) {
  // Autentikasi upload
  if (!env.UPLOAD_API_KEY) {
    return json({
      success: false,
      error: "UPLOAD_API_KEY belum dikonfigurasi."
    }, 500);
  }

  const authorization = request.headers.get("Authorization");

  if (authorization !== `Bearer ${env.UPLOAD_API_KEY}`) {
    return json({
      success: false,
      error: "Akses upload tidak diizinkan."
    }, 401);
  }

  const form = await request.formData();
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

    if (!sheetName) throw new Error("Sheet Excel tidak ditemukan.");

    const sheet = workbook.Sheets[sheetName];

    const rows = XLSX.utils.sheet_to_json(sheet, {
      header: 1,
      defval: null,
      raw: true
    });

    // Deteksi baris header secara dinamis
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

    // Ambil master merchant aktif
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

    // Baca seluruh baris realtime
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

      // Status tidak valid membatalkan seluruh upload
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

    // Transaksi: ganti data aktif secara keseluruhan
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

    // Catat kegagalan tanpa mengubah data realtime sebelumnya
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

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;

    if (request.method === "OPTIONS") {
  return new Response(null, {
    status: 204,
    headers: {
      ...corsHeaders,
      "Access-Control-Max-Age": "86400"
    }
  });
}

    try {
      // Upload Excel
      if (path === "/api/admin/upload" && request.method === "POST") {
        return await processUpload(request, env);
      }

      // Tes database
      if (path === "/api/test-db") {
        const result = await queryDatabase(
          env,
          `SELECT current_database() AS database_name,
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

      // Dashboard summary
      if (path === "/api/dashboard") {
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
             ORDER BY uploaded_at DESC LIMIT 1) AS last_upload_time,
            (SELECT filename FROM upload_history
             WHERE process_status = 'SUCCESS'
             ORDER BY uploaded_at DESC LIMIT 1) AS last_filename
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

      // Daftar NOT OK
      if (path === "/api/monitoring/not-ok") {
        const search = (url.searchParams.get("search") || "").trim();
        const limit = Math.min(
          Math.max(Number(url.searchParams.get("limit")) || 100, 1),
          500
        );
        const offset = Math.max(
          Number(url.searchParams.get("offset")) || 0, 0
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

      return json({
        success: true,
        app: "Monitoring Standby API",
        message: "Worker aktif"
      });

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
