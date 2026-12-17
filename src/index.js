import { Client } from "pg";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type"
};

function json(data, status = 200) {
  return Response.json(data, {
    status,
    headers: corsHeaders
  });
}

async function queryDatabase(env, sql, params = []) {
  const client = new Client({
    connectionString: env.HYPERDRIVE.connectionString
  });

  try {
    await client.connect();
    const result = await client.query(sql, params);
    return result;
  } finally {
    await client.end().catch(() => {});
  }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;

    if (request.method === "OPTIONS") {
      return new Response(null, { headers: corsHeaders });
    }

    try {
      // 1. Tes koneksi database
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

      // 2. Dashboard summary
      if (path === "/api/dashboard") {
        const result = await queryDatabase(
          env,
          `SELECT
            (SELECT COUNT(*)
             FROM master_merchants
             WHERE is_active = true) AS total_master,

            COUNT(*) FILTER (
              WHERE rc.status_check = 'OK'
            ) AS ok_count,

            COUNT(*) FILTER (
              WHERE rc.status_check = 'NOT OK'
            ) AS not_ok_count,

            MAX(uh.uploaded_at) AS last_upload_time,

            (SELECT filename
             FROM upload_history
             WHERE process_status = 'SUCCESS'
             ORDER BY uploaded_at DESC
             LIMIT 1) AS last_filename

          FROM realtime_current rc
          JOIN master_merchants mm
            ON mm.tid = rc.tid
           AND mm.is_active = true

          LEFT JOIN upload_history uh
            ON uh.id = rc.upload_id`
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

      // 3. Daftar merchant NOT OK
      if (path === "/api/monitoring/not-ok") {
        const search = (url.searchParams.get("search") || "").trim();
        const limit = Math.min(
          Math.max(Number(url.searchParams.get("limit")) || 100, 1),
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
