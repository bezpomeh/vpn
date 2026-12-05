import { serveSummary } from "../lib/gateway.mjs";

export const config = { path: "/stats/summary" };

export default function handler() {
  return serveSummary();
}
