import { serveSub } from "../lib/gateway";

export const config = { runtime: "edge" };

export default function handler(req: Request): Promise<Response> {
  return serveSub(req);
}
