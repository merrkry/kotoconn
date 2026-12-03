import * as k from "@kotoconn/bindings";
import { lookup } from "node:dns/promises";

// The TypeScript suite changes the TCP destination. UDP cannot rewrite targets.
export async function destination(target: k.Endpoint, rewrite: boolean): Promise<k.Endpoint> {
  if (target.port === 9003) throw new Error("e2e handler failure");
  const port: number = rewrite ? 9001 : target.port;
  const address = rewrite ? k.ip((await lookup("echo")).address) : target.ip;
  if (address === undefined) {
    throw new Error("expected IP destination");
  }
  return await Promise.resolve(k.ipEndpoint(address, port));
}
