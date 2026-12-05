import { serveHealth } from "../lib/gateway.mjs";

export const config = { path: "/health" };

export default function handler() {
  return serveHealth();
}
