import { Client } from "pg";

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname !== "/api/test-db") {
      return Response.json({
        success: true,
        app: "Monitoring Standby API",
        message: "Worker aktif"
      });
    }

    const client = new Client({
      connectionString: env.HYPERDRIVE.connectionString
    });

    try {
      await client.connect();

      const result = await client.query(`
        SELECT
          current_database() AS database_name,
          COUNT(*) AS total_master
        FROM master_merchants
        WHERE is_active = true
      `);

      return Response.json({
        success: true,
        message: "Koneksi Neon berhasil!",
        database: result.rows[0].database_name,
        total_master: Number(result.rows[0].total_master)
      });

    } catch (error) {
      console.error(error);

      return Response.json({
        success: false,
        error: error.message
      }, { status: 500 });

    } finally {
      await client.end().catch(() => {});
    }
  }
};
