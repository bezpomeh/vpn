import { serveSub } from "../lib/gateway.mjs";

export const config = { path: "/sub" };

export default function handler(req, context) {
  return serveSub(req, context);
}
