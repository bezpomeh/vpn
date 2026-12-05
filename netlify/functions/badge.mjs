import { serveBadge } from "../lib/gateway.mjs";

export const config = { path: "/stats/badge.svg" };

export default function handler() {
  return serveBadge();
}
