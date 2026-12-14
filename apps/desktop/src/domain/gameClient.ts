// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Capybara_sea

import type { Client, LauncherStatus } from "@/lib/backend/launcher"

/** Unknown accounts must not silently launch the wrong client. */
export function gameClient(uid: number | null): Client | undefined {
  if (uid === null) return undefined
  const digits = String(uid)
  if (/^[1235]\d{8}$/.test(digits)) return "cn"
  if (/^(?:[6789]|18)\d{8}$/.test(digits)) return "global"
  return undefined
}

export function launchButtonState(
  status: LauncherStatus,
  uid: number | null,
  launching: Client | null = null,
): Client | "choose" | "starting" | "running" | null {
  const { cn, global } = status.prefs
  if (!cn.path && !global.path) return null
  if (status.running) return "running"
  if (launching) return "starting"
  if (status.running === null) return null
  if (cn.path && global.path) return gameClient(uid) ?? "choose"
  return cn.path ? "cn" : "global"
}
