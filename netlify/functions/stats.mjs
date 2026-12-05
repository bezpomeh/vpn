import { serveStats } from "../lib/gateway.mjs";

export const config = { path: "/stats" };

export default function handler(req) {
  return serveStats(req);
}
