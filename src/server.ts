// Boot: read config once, refuse to start on bad config, serve.
import { createApp } from "./app.ts";
import { loadConfig } from "./config.ts";

const { config, ephemeral } = await loadConfig(process.env).catch((err: Error) => {
  console.error(`config error: ${err.message}`);
  return process.exit(1);
});
if (ephemeral) console.log("SESSION_SECRET_FILE not set: session tokens are signed with a random key for this process only");
const server = Bun.serve({ port: config.port, fetch: createApp(config).fetch });
console.log(JSON.stringify({ event: "listening", port: server.port, tokenbar_origin: config.tokenbarOrigin, audience: config.audience,
  public_origin: config.publicOrigin ?? "each request's Host",
  state: "in memory, per process: sessions and rate limits reset on restart and are not shared between replicas" }));
