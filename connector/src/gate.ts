import { allowsMailbox, allowsUpdates, type Access } from "./types";

export const ALLOWED_RPC_METHODS = new Set(["initialize", "notifications/initialized", "tools/list", "tools/call"]);

export function toolsFor(access: Access): Set<string> {
  const names = new Set<string>();
  if (allowsUpdates(access)) {
    names.add("get_approved_updates");
    names.add("acknowledge_update");
    names.add("submit_health_report");
  }
  if (allowsMailbox(access)) {
    names.add("post_item");
    names.add("list_items");
    names.add("acknowledge_item");
  }
  return names;
}

export interface RpcMessage {
  id?: unknown;
  method?: unknown;
  params?: unknown;
}

export function readRpc(text: string): RpcMessage | null {
  if (text.length > 16_384) return null;
  try {
    const parsed: unknown = JSON.parse(text);
    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) return null;
    return parsed as RpcMessage;
  } catch {
    return null;
  }
}

export function rpcToolName(message: RpcMessage): string | null {
  if (message.method !== "tools/call") return null;
  const params = message.params;
  if (typeof params !== "object" || params === null) return null;
  const name = (params as { name?: unknown }).name;
  return typeof name === "string" ? name : null;
}
