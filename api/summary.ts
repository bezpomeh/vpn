import { serveSummary } from "../lib/gateway";

export const config = { runtime: "edge" };

export default function handler(): Promise<Response> {
  return serveSummary();
}
