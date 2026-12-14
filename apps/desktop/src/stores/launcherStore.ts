// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Capybara_sea

import { create } from "zustand"
import { launchButtonState } from "@/domain/gameClient"
import { text } from "@/i18n"
import { toBackendError } from "@/lib/backend"
import {
  type Action,
  type Client,
  configureGame,
  GAME_FILES,
  type LauncherStatus,
  launcherStatus,
  launchGame,
  setStarward,
} from "@/lib/backend/launcher"

const t = text.launcher

function reason(e: unknown, client: Client) {
  const error = toBackendError(e)
  switch (error.kind) {
    case "invalidGame":
      return t.invalid(GAME_FILES[client])
    case "running":
      return t.running
    case "scanFailed":
      return t.scanFailed
    case "changed":
      return t.changed
    case "storage":
      return t.storage
    default:
      return text.withReason(t.failed, error.message)
  }
}

type LauncherState = {
  status: LauncherStatus | null
  loadError: boolean
  editing: boolean
  launching: Client | null
  repair: Client | null
  error: string | null
  starwardWarning: boolean
  toggleStarward: (enabled: boolean) => Promise<void>
  refresh: () => Promise<void>
  configure: (client: Client, action: Action) => Promise<boolean>
  launch: (client: Client) => Promise<void>
  closeRepair: () => void
}

/** The running state is independent of the selected account. */
export function hasGameClock({ status, loadError }: LauncherState) {
  return (
    !loadError &&
    status !== null &&
    status.startedAt !== null &&
    launchButtonState(status, null) === "running"
  )
}

let reads = 0
let timeout: ReturnType<typeof setTimeout> | undefined

export const useLauncherStore = create<LauncherState>((set, get) => ({
  status: null,
  loadError: false,
  editing: false,
  launching: null,
  repair: null,
  error: null,
  starwardWarning: false,
  async toggleStarward(enabled) {
    const { status, editing, launching, loadError } = get()
    if (editing || launching || loadError || !status?.starwardAvailable) return
    set({ editing: true, error: null })
    try {
      await setStarward(enabled)
      await get().refresh()
    } catch {
      set({ error: t.storage })
    } finally {
      set({ editing: false })
    }
  },
  async refresh() {
    const read = ++reads
    try {
      const status = await launcherStatus()
      if (read !== reads) return
      set({ status, loadError: false })
      if (status.running) {
        clearTimeout(timeout)
        set({ launching: null, repair: null })
      }
    } catch {
      if (read === reads) set({ loadError: true })
    }
  },
  async configure(client, action) {
    if (get().editing || get().launching) return false
    set({ editing: true, error: null })
    try {
      const changed = await configureGame(client, action)
      if (changed) await get().refresh()
      return changed
    } catch (e) {
      set({ error: reason(e, client) })
      if (toBackendError(e).kind === "changed" || action.kind === "answer") await get().refresh()
      return false
    } finally {
      set({ editing: false })
    }
  },
  async launch(client) {
    if (get().launching || get().editing || get().status?.running !== false) return
    set({ launching: client, repair: null, error: null })
    try {
      const outcome = await launchGame(client)
      if (outcome === "starwardFailed") set({ starwardWarning: true })
      // A quick exit or a failed start must not leave the button busy forever.
      if (get().launching === client) {
        timeout = setTimeout(async () => {
          await get().refresh()
          if (get().launching === client) set({ launching: null, error: t.timeout })
        }, 15000)
      }
    } catch (e) {
      const { kind } = toBackendError(e)
      set({ launching: null })
      if (kind === "invalidGame") set({ repair: client })
      else if (kind !== "cancelled") set({ error: reason(e, client) })
      if (kind === "running") await get().refresh()
    }
  },
  closeRepair() {
    set({ repair: null, error: null })
  },
}))
