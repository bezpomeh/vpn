import { serveHealth } from "../lib/gateway";

export const config = { runtime: "edge" };

export default function handler(): Response {
  return serveHealth();
}
