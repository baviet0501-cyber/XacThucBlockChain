import net from "node:net";

const canConnect = (port) =>
  new Promise((resolve) => {
    const socket = net.createConnection({ host: "127.0.0.1", port, timeout: 1500 });

    socket.on("connect", () => {
      socket.end();
      resolve(true);
    });
    socket.on("timeout", () => {
      socket.destroy();
      resolve(false);
    });
    socket.on("error", () => resolve(false));
  });

const postgresOnline = await canConnect(5432);
const redisOnline = await canConnect(6379);

if (!postgresOnline) {
  console.error("PostgreSQL is not reachable at localhost:5432.");
  console.error("");
  console.error("This project no longer uses Docker for local infrastructure.");
  console.error("Install PostgreSQL locally, or point DATABASE_URL to a managed PostgreSQL service such as Neon or Supabase.");
  console.error("");
  console.error("Native Windows setup:");
  console.error("  winget install -e --id PostgreSQL.PostgreSQL.16");
  console.error("");
  console.error("Then create the dev role/database with psql:");
  console.error("  CREATE USER mfa WITH PASSWORD 'mfa_dev_password';");
  console.error("  CREATE DATABASE blockchain_mfa OWNER mfa;");
  console.error("  CREATE DATABASE blockchain_mfa_test OWNER mfa;");
  console.error("");
  console.error("After PostgreSQL is running:");
  console.error("  npm.cmd run db:setup:native");
  console.error("  npm.cmd run db:migrate");
  console.error("  npm.cmd run test:native");
  console.error("  npm.cmd run dev");
  process.exit(1);
}

console.log("PostgreSQL is reachable at localhost:5432.");

if (redisOnline) {
  console.log("Redis is reachable at localhost:6379.");
} else {
  console.log("Redis is not running at localhost:6379; the API will use in-memory local dev storage unless REDIS_URL is configured.");
}
