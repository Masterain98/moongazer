// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Capybara_sea

//! Windows game discovery and launch. Only confirmed preferences reach the database.
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, Manager, State};
use tauri_plugin_dialog::DialogExt;

use crate::capture::service::GAME_PROCESSES;
use crate::snapshots::Storage;
use crate::win::{self, ElevateError, capture::Running};

const KEY: &str = "game-launcher";
const CHANGED: &str = "launcher-changed";

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Client {
    Cn,
    Global,
}

impl Client {
    fn exe(self) -> &'static str {
        GAME_PROCESSES[self as usize]
    }

    fn matches(self, path: &Path) -> bool {
        path.is_absolute()
            && path.to_str().is_some_and(|p| !p.contains('\0'))
            && path
                .file_name()
                .is_some_and(|name| name.eq_ignore_ascii_case(self.exe()))
    }

    fn validate(self, path: &Path) -> Result<(), Error> {
        if !self.matches(path) || !path.is_file() || !win::capture::is_game_binary(path) {
            return Err(Error::InvalidGame);
        }
        Ok(())
    }
}

#[derive(Clone, Default, Serialize, Deserialize, PartialEq)]
struct Preference {
    path: Option<PathBuf>,
    silent: bool,
    // "Not now" also survives restarting Moongazer mid-game. No path is stored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    skipped_run: Option<(u32, u64)>,
}

#[derive(Clone, Default, Serialize, Deserialize, PartialEq)]
struct Preferences {
    cn: Preference,
    global: Preference,
    // None on first use and in settings saved before Starward support.
    starward: Option<bool>,
}

impl Preferences {
    fn save(&self, storage: &Storage) -> Result<(), Error> {
        let json = serde_json::to_string(self).map_err(|_| Error::Storage)?;
        storage.set_setting(KEY, &json).map_err(|_| Error::Storage)
    }
}

#[derive(Clone, Default, Serialize, PartialEq)]
struct Detection {
    #[serde(skip)]
    process: Option<(u32, Option<u64>)>,
    #[serde(skip)]
    resolved: bool,
    // Keep a pending question even if the game closes while the window is hidden.
    candidate: Option<PathBuf>,
}

impl Detection {
    fn update(
        &mut self,
        found: Option<&Running>,
        client: Client,
        pref: &Preference,
        query: impl FnOnce(u32) -> Option<PathBuf>,
    ) {
        let process = found.map(|p| (p.pid, p.started_ms));
        if self.process != process {
            self.process = process;
            self.resolved = false;
            if process.is_some() {
                self.candidate = None;
            }
        }
        if let Some(p) = found
            && !self.resolved
            && !pref.silent
            && !p
                .started_ms
                .is_some_and(|at| pref.skipped_run == Some((p.pid, at)))
            && let Some(path) = query(p.pid).filter(|path| client.matches(path))
        {
            self.resolved = true;
            let same = pref
                .path
                .as_ref()
                .is_some_and(|old| old.as_os_str().eq_ignore_ascii_case(path.as_os_str()));
            self.candidate = (!same).then_some(path);
        }
    }
}

#[derive(Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Status {
    prefs: Preferences,
    cn: Detection,
    global: Detection,
    // Unknown until the first successful scan, or if the OS query fails.
    running: Option<bool>,
    // Unix milliseconds of the oldest game process still running.
    started_at: Option<u64>,
}

impl Status {
    fn observe(
        &mut self,
        processes: Option<&[Running]>,
        query: impl Fn(u32) -> Option<PathBuf>,
    ) -> bool {
        let before = (
            self.running,
            self.started_at,
            self.cn.clone(),
            self.global.clone(),
        );
        self.running = processes.map(|ps| !ps.is_empty());
        self.started_at = processes.and_then(|ps| ps.iter().filter_map(|p| p.started_ms).min());
        if let Some(ps) = processes {
            for (client, detection, pref) in [
                (Client::Cn, &mut self.cn, &self.prefs.cn),
                (Client::Global, &mut self.global, &self.prefs.global),
            ] {
                detection.update(
                    ps.iter().find(|p| p.name == client.exe()),
                    client,
                    pref,
                    &query,
                );
            }
        }
        before.0 != self.running
            || before.1 != self.started_at
            || before.2 != self.cn
            || before.3 != self.global
    }

    fn change(
        &mut self,
        client: Client,
        action: Action,
        picked: Option<PathBuf>,
    ) -> Result<(), Error> {
        let (pref, detection) = match client {
            Client::Cn => (&mut self.prefs.cn, &mut self.cn),
            Client::Global => (&mut self.prefs.global, &mut self.global),
        };
        match action {
            Action::Pick => {
                let path = picked.ok_or(Error::InvalidGame)?;
                client.validate(&path)?;
                pref.path = Some(path);
                pref.skipped_run = None;
            }
            Action::Clear => {
                pref.path = None;
                pref.skipped_run = None;
            }
            Action::SetSilent { silent } => {
                pref.silent = silent;
                pref.skipped_run = None;
                detection.resolved = false;
            }
            Action::Answer {
                candidate,
                save,
                silent,
            } => {
                // Never accept a path supplied by the page as a new executable.
                let path = detection
                    .candidate
                    .as_ref()
                    .filter(|p| **p == candidate)
                    .ok_or(Error::Changed)?;
                if save {
                    client.validate(path)?;
                    pref.path = Some(path.clone());
                    pref.skipped_run = None;
                } else {
                    pref.silent = silent;
                    pref.skipped_run = match detection.process {
                        Some((pid, Some(at))) if !silent => Some((pid, at)),
                        _ => None,
                    };
                }
            }
        }
        detection.candidate = None;
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum Action {
    Pick,
    Clear,
    SetSilent {
        silent: bool,
    },
    Answer {
        candidate: PathBuf,
        save: bool,
        silent: bool,
    },
}

#[derive(Debug, Serialize)]
#[serde(tag = "kind", content = "message", rename_all = "camelCase")]
pub enum Error {
    InvalidGame,
    Changed,
    Running,
    ScanFailed,
    Cancelled,
    Storage,
    Failed(String),
}

pub struct Launcher {
    status: Mutex<Option<Status>>,
    launching: Mutex<()>,
}

impl Launcher {
    pub fn new(storage: &Storage) -> Self {
        let prefs = storage
            .read_setting(KEY)
            .ok()
            .and_then(|value| match value {
                Some(json) => serde_json::from_str(&json).ok(),
                None => Some(Preferences::default()),
            });
        Self {
            status: Mutex::new(prefs.map(|prefs| Status {
                prefs,
                ..Status::default()
            })),
            launching: Mutex::new(()),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Option<Status>> {
        self.status.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn configure(
        &self,
        storage: &Storage,
        client: Client,
        action: Action,
        picked: Option<PathBuf>,
    ) -> Result<(), Error> {
        let mut state = self.lock();
        let status = state.as_mut().ok_or(Error::Storage)?;
        let mut next = status.clone();
        let dismiss = matches!(action, Action::Answer { save: false, .. });
        next.change(client, action, picked)?;
        if next.prefs != status.prefs && next.prefs.save(storage).is_err() {
            // A full disk must not trap the user in a modal dialog.
            if dismiss {
                status.cn = next.cn;
                status.global = next.global;
            }
            return Err(Error::Storage);
        }
        *status = next;
        Ok(())
    }

    fn set_starward(&self, storage: &Storage, enabled: bool) -> Result<(), Error> {
        let mut state = self.lock();
        let prefs = &mut state.as_mut().ok_or(Error::Storage)?.prefs;
        let mut next = prefs.clone();
        next.starward = Some(enabled);
        next.save(storage)?;
        *prefs = next;
        Ok(())
    }
}

pub fn observe(app: &AppHandle, processes: Option<&[Running]>) {
    // Never stall the sync supervisor on a file picker, path check or DB write.
    let launcher = app.state::<Launcher>();
    let Ok(mut state) = launcher.status.try_lock() else {
        return;
    };
    let changed = state
        .as_mut()
        .is_some_and(|s| s.observe(processes, |pid| win::grant::image_path(pid).ok()));
    drop(state);
    if changed {
        let _ = app.emit(CHANGED, ());
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LauncherView {
    #[serde(flatten)]
    status: Status,
    starward_available: bool,
}

#[tauri::command]
pub async fn launcher_status(launcher: State<'_, Launcher>) -> Result<LauncherView, Error> {
    // Do not hold the launcher's lock during a shell lookup.
    let starward_available = tauri::async_runtime::spawn_blocking(win::starward::available)
        .await
        .unwrap_or(false);
    let status = launcher.lock().clone().ok_or(Error::Storage)?;
    Ok(LauncherView {
        status,
        starward_available,
    })
}

#[tauri::command]
pub async fn set_starward(app: AppHandle, enabled: bool) -> Result<(), Error> {
    app.state::<Launcher>()
        .set_starward(&app.state::<Storage>(), enabled)
}

#[tauri::command]
pub async fn configure_game(app: AppHandle, client: Client, action: Action) -> Result<bool, Error> {
    let picked = if matches!(action, Action::Pick) {
        let mut dialog = app.dialog().file().add_filter(client.exe(), &["exe"]);
        if let Some(window) = app.get_webview_window("main") {
            dialog = dialog.set_parent(&window);
        }
        let Some(file) = dialog.blocking_pick_file() else {
            return Ok(false);
        };
        Some(file.into_path().map_err(|_| Error::InvalidGame)?)
    } else {
        None
    };
    app.state::<Launcher>()
        .configure(&app.state::<Storage>(), client, action, picked)?;
    Ok(true)
}

#[derive(Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum LaunchOutcome {
    Started,
    StarwardFailed,
}

// Only a successful launch owns a playtime request. Process scans also see
// externally launched games and must never trigger this.
fn after_launch(
    client: Client,
    pid: u32,
    preference: Option<bool>,
    available: impl FnOnce() -> bool,
    send: impl FnOnce(&str) -> bool,
) -> LaunchOutcome {
    if preference == Some(false) || !available() {
        return LaunchOutcome::Started;
    }
    let region = match client {
        Client::Cn => "hk4e_cn",
        Client::Global => "hk4e_global",
    };
    // Starward parses a signed Int32. Omitting the PID or sending zero
    // could attach the timer to a different game process.
    if pid == 0
        || pid > i32::MAX as u32
        || !send(&format!("starward://playtime/{region}?pid={pid}"))
    {
        return LaunchOutcome::StarwardFailed;
    }
    LaunchOutcome::Started
}

#[tauri::command]
pub async fn launch_game(app: AppHandle, client: Client) -> Result<LaunchOutcome, Error> {
    tauri::async_runtime::spawn_blocking(move || {
        let launcher = app.state::<Launcher>();
        let _guard = launcher.launching.try_lock().map_err(|_| Error::Running)?;
        let (path, starward) = {
            let state = launcher.lock();
            let prefs = &state.as_ref().ok_or(Error::Storage)?.prefs;
            let path = match client {
                Client::Cn => &prefs.cn,
                Client::Global => &prefs.global,
            }
            .path
            .clone()
            .ok_or(Error::InvalidGame)?;
            (path, prefs.starward)
        };
        client.validate(&path)?;
        let processes = win::capture::find_processes(&GAME_PROCESSES, &mut Vec::new())
            .ok_or(Error::ScanFailed)?;
        if !processes.is_empty() {
            return Err(Error::Running);
        }
        let owner = app
            .get_webview_window("main")
            .and_then(|w| w.hwnd().ok())
            .map(|h| h.0 as isize);
        let pid = win::capture::open_game(&path, owner).map_err(|e| match e {
            ElevateError::Declined => Error::Cancelled,
            ElevateError::Failed(err) => Error::Failed(err.to_string()),
        })?;
        Ok(after_launch(
            client,
            pid,
            starward,
            win::starward::available,
            win::starward::send_playtime,
        ))
    })
    .await
    .map_err(|err| Error::Failed(err.to_string()))?
}

#[cfg(test)]
mod tests {
    use super::*;

    fn game(client: Client, pid: u32) -> Running {
        Running {
            name: client.exe().into(),
            pid,
            started_ms: Some(100),
        }
    }

    fn decline(candidate: &Path, silent: bool) -> Action {
        Action::Answer {
            candidate: candidate.into(),
            save: false,
            silent,
        }
    }

    #[test]
    fn playtime_uses_the_launched_client_and_pid_once() {
        for (client, expected) in [
            (Client::Cn, "starward://playtime/hk4e_cn?pid=1122"),
            (Client::Global, "starward://playtime/hk4e_global?pid=1122"),
        ] {
            for pref in [None, Some(true)] {
                let mut calls = Vec::new();
                let result = after_launch(
                    client,
                    1122,
                    pref,
                    || true,
                    |uri| {
                        calls.push(uri.to_owned());
                        true
                    },
                );
                assert_eq!(result, LaunchOutcome::Started);
                assert_eq!(calls, [expected]);
            }
        }
    }

    #[test]
    fn playtime_is_optional_and_never_turns_a_launch_into_an_error() {
        for (pref, available) in [(None, false), (Some(true), false), (Some(false), true)] {
            assert_eq!(
                after_launch(Client::Cn, 42, pref, || available, |_| panic!("disabled")),
                LaunchOutcome::Started
            );
        }
        for pid in [0, u32::MAX] {
            assert_eq!(
                after_launch(
                    Client::Global,
                    pid,
                    None,
                    || true,
                    |_| panic!("invalid PID")
                ),
                LaunchOutcome::StarwardFailed
            );
        }
        let warning = after_launch(Client::Cn, 42, None, || true, |_| false);
        assert_eq!(serde_json::to_value(warning).unwrap(), "starwardFailed");
    }

    #[test]
    fn starward_choice_survives_old_settings_path_edits_and_restarts() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::open(dir.path().into());
        storage
            .set_setting(
                KEY,
                r#"{"cn":{"path":null,"silent":true},"global":{"path":null,"silent":false}}"#,
            )
            .unwrap();
        let launcher = Launcher::new(&storage);
        assert_eq!(launcher.lock().as_ref().unwrap().prefs.starward, None);
        for choice in [false, true] {
            launcher.set_starward(&storage, choice).unwrap();
            launcher
                .configure(
                    &storage,
                    Client::Global,
                    Action::SetSilent { silent: !choice },
                    None,
                )
                .unwrap();
            let restored = Launcher::new(&storage).lock().clone().unwrap();
            assert_eq!(restored.prefs.starward, Some(choice));
            assert!(restored.prefs.cn.silent);
            for available in [false, true] {
                let view = LauncherView {
                    status: restored.clone(),
                    starward_available: available,
                };
                let json = serde_json::to_value(view).unwrap();
                assert_eq!(json["starwardAvailable"], available);
                assert_eq!(json["prefs"]["starward"], choice);
            }
        }
    }

    #[test]
    fn runtime_follows_the_oldest_live_game_even_without_path_access() {
        let mut status = Status::default();
        let mut games = [game(Client::Cn, 10), game(Client::Global, 20)];
        games[0].started_ms = Some(700);
        assert!(status.observe(Some(&games), |_| None));
        assert_eq!(status.started_at, Some(100));
        assert!(!status.observe(Some(&games), |_| None));
        assert!(status.observe(Some(&games[..1]), |_| None));
        assert_eq!(status.started_at, Some(700));
        assert_eq!(serde_json::to_value(&status).unwrap()["startedAt"], 700);
        games[0].started_ms = None;
        assert!(status.observe(Some(&games[..1]), |_| None));
        assert_eq!(status.running, Some(true));
        assert_eq!(status.started_at, None);
        assert!(status.observe(Some(&[]), |_| None));
        assert_eq!(status.running, Some(false));
        assert_eq!(status.started_at, None);
    }

    #[test]
    fn changes_are_isolated_and_rejections_are_not_saved_as_paths() {
        let mut status = Status::default();
        let mut games = [game(Client::Cn, 10), game(Client::Global, 20)];
        let cn = PathBuf::from(r"D:\Games\YuanShen.exe");
        let global = PathBuf::from(r"D:\Games\GenshinImpact.exe");
        let query = |pid| {
            Some(if pid == 10 {
                cn.clone()
            } else {
                global.clone()
            })
        };
        assert!(status.observe(Some(&games), query));
        assert_eq!(status.cn.candidate.as_ref(), Some(&cn));
        assert_eq!(status.global.candidate.as_ref(), Some(&global));
        status
            .change(Client::Cn, decline(&cn, false), None)
            .unwrap();
        status
            .change(Client::Global, decline(&global, true), None)
            .unwrap();
        assert!(!status.observe(Some(&games), |_| panic!("repeated query")));
        assert!(status.cn.candidate.is_none());
        assert!(status.global.candidate.is_none());
        let stored = serde_json::to_string(&status.prefs).unwrap();
        assert!(!stored.contains("Games"));
        let restored: Preferences = serde_json::from_str(&stored).unwrap();
        assert!(!restored.cn.silent && restored.global.silent);
        let mut reopened = Status {
            prefs: restored,
            ..Status::default()
        };
        reopened.observe(Some(&games), |_| panic!("already declined this run"));
        assert_eq!(reopened.running, Some(true));
        status.observe(None, query);
        assert_eq!(status.running, None);
        status.observe(Some(&games), query);
        assert!(status.cn.candidate.is_none());
        status.observe(Some(&[]), query);
        assert_eq!(status.running, Some(false));
        games[0].started_ms = Some(101);
        status.observe(Some(&games), query);
        assert_eq!(status.cn.candidate.as_ref(), Some(&cn));
        assert!(status.global.candidate.is_none());
        status
            .change(Client::Global, Action::SetSilent { silent: false }, None)
            .unwrap();
        status.observe(Some(&games), query);
        assert_eq!(status.global.candidate, Some(global));
    }

    #[test]
    fn unknown_path_still_counts_as_running_and_a_new_process_can_move() {
        let mut status = Status::default();
        let mut games = [game(Client::Cn, 10)];
        let old = PathBuf::from(r"C:\Game\YuanShen.exe");
        let new = PathBuf::from(r"D:\Game\YuanShen.exe");
        status.prefs.cn.path = Some(old.clone());
        status.observe(Some(&games), |_| None);
        assert_eq!(status.running, Some(true));
        status.observe(Some(&games), |_| Some(r"c:\game\YUANSHEN.EXE".into()));
        assert!(status.cn.candidate.is_none());
        games[0].started_ms = Some(200);
        status.observe(Some(&games), |_| Some(new.clone()));
        status.observe(Some(&[]), |_| None);
        assert_eq!(status.cn.candidate.as_ref(), Some(&new));
        assert!(matches!(
            status.change(Client::Cn, decline(&old, false), None),
            Err(Error::Changed)
        ));
        status
            .change(Client::Cn, decline(&new, false), None)
            .unwrap();
        assert_eq!(status.prefs.cn.path, Some(old));
    }

    #[test]
    fn only_confirmed_settings_survive_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::open(dir.path().into());
        let launcher = Launcher::new(&storage);
        let path = dir.path().join("YuanShen.exe");
        std::fs::copy(win::capture::system_dir().unwrap().join("where.exe"), &path).unwrap();
        launcher
            .configure(&storage, Client::Cn, Action::Pick, Some(path.clone()))
            .unwrap();
        launcher
            .configure(
                &storage,
                Client::Global,
                Action::SetSilent { silent: true },
                None,
            )
            .unwrap();
        let restored = Launcher::new(&storage);
        let snapshot = restored.lock().clone().unwrap();
        assert_eq!(snapshot.prefs.cn.path, Some(path));
        assert!(snapshot.prefs.global.silent);
        assert!(snapshot.prefs.global.path.is_none());
        assert_eq!(snapshot.running, None);
        launcher
            .configure(&storage, Client::Cn, Action::Clear, None)
            .unwrap();
        assert!(
            Launcher::new(&storage)
                .lock()
                .as_ref()
                .unwrap()
                .prefs
                .cn
                .path
                .is_none()
        );
    }

    #[test]
    fn native_selection_and_confirmation_validate_the_correct_file_before_replacing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("YuanShen.exe");
        let mut status = Status::default();
        assert!(!Client::Cn.matches(Path::new("YuanShen.exe")));
        assert!(!Client::Cn.matches(Path::new(r"C:\GenshinImpact.exe")));
        assert!(!Client::Cn.matches(Path::new(r"C:\YuanShen.exe.lnk")));
        assert!(Client::Cn.validate(&path).is_err());
        std::fs::write(&path, b"invalid").unwrap();
        assert!(Client::Cn.validate(&path).is_err());
        // A trusted Windows PE fixture for file checks only. No process is launched.
        std::fs::copy(win::capture::system_dir().unwrap().join("where.exe"), &path).unwrap();
        assert!(
            status
                .change(Client::Global, Action::Pick, Some(path.clone()))
                .is_err()
        );
        status.observe(Some(&[game(Client::Cn, 1)]), |_| Some(path.clone()));
        let answer = Action::Answer {
            candidate: path.clone(),
            save: true,
            silent: false,
        };
        status.change(Client::Cn, answer, None).unwrap();
        assert_eq!(status.prefs.cn.path.as_ref(), Some(&path));
        assert!(status.cn.candidate.is_none());
        assert!(
            status
                .change(Client::Cn, Action::Pick, Some(dir.path().join("wrong.exe")))
                .is_err()
        );
        assert_eq!(status.prefs.cn.path.as_ref(), Some(&path));
        status.change(Client::Cn, Action::Clear, None).unwrap();
        assert!(status.prefs.cn.path.is_none());
        status
            .change(Client::Cn, Action::Pick, Some(path.clone()))
            .unwrap();
        assert_eq!(status.prefs.cn.path, Some(path));
    }
}
