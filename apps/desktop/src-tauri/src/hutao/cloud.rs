// SPDX-License-Identifier: MIT
// Copyright (c) 2026 DGP-Studio (https://github.com/DGP-Studio)

//! A short-lived Passport session to restore only the wishes a user selects.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use chrono::NaiveDateTime;
use reqwest::{Client, RequestBuilder, StatusCode, header::CONTENT_TYPE, redirect::Policy};
use rsa::pkcs8::DecodePublicKey;
use rsa::rand_core::{OsRng, RngCore};
use rsa::{Oaep, RsaPublicKey};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use sha1::Sha1;
use storage::Wish;
use tauri::State;

use super::ItemMeta;
use crate::snapshots::Storage;
use crate::wishes::{GACHA_TYPES, now_ms};

const HOMA: &str = "https://homa.snapgenshin.com";
const LOGIN_FAILED: i32 = 514_002;
// The public RSA key used by Snap Hutao's Passport v2 client, as DER in Base64.
const PASSPORT_KEY: &str = concat!(
    "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA5W2SEyZSlP2zBI1Sn8Gd",
    "TwbZoXlUGNKyoVrY8SVYu9GMefdGZCrUQNkCG/Np8pWPmSSEFGd5oeug/oIMtCZQ",
    "NOn0drlR+pul/XZ1KQhKmj/arWjN1XNok2qXF7uxhqD0JyNT/Fxy6QvzqIpBsM9S",
    "7ajm8/BOGlPG1SInDPaqTdTRTT30AuN+IhWEEFwT3Ctv1SmDupHs2Oan5qM7Y3uw",
    "b6K1rbnk5YokiV2FzHajGUymmSKXqtG1USZzwPqImpYb4Z0M/StPFWdsKqexBqMM",
    "mkXckI5O98GdlszEmQ0Ejv5Fx9fR2rXRwM76S4iZTfabYpiMbb4bM42mHMauupj6",
    "9QIDAQAB",
);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum RestoreError {
    InvalidCredentials,
    SessionExpired,
    ServiceUnavailable,
    InvalidSelection,
    InvalidBackup,
    Canceled,
    Storage,
}

#[derive(Default)]
pub struct RestoreState(Mutex<Option<Attempt>>);

struct Attempt {
    id: String,
    passport: Option<Arc<Passport>>,
}

struct Passport {
    client: Client,
    access_token: String,
    encrypted_device_id: String,
}

#[derive(Deserialize)]
struct Envelope<T> {
    retcode: i32,
    data: Option<T>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct LoginData {
    access_token: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct CloudEntry {
    uid: String,
    item_count: usize,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupEntry {
    uid: u64,
    item_count: usize,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Restored {
    uid: u64,
    added: usize,
    known: usize,
    unknown_items: usize,
}

#[tauri::command]
pub async fn login_hutao_restore(
    state: State<'_, RestoreState>,
    attempt: String,
    email: String,
    password: String,
) -> Result<Vec<BackupEntry>, RestoreError> {
    let login = Passport::login_request(email, password)?;
    let previous = state
        .0
        .lock()
        .map_err(|_| RestoreError::Canceled)?
        .replace(Attempt {
            id: attempt.clone(),
            passport: None,
        });
    revoke(previous.and_then(|previous| previous.passport));

    let passport = match Passport::login(login).await {
        Ok(passport) => Arc::new(passport),
        Err(error) => {
            let _ = state.take(&attempt);
            return Err(error);
        }
    };
    let entries = passport.entries().await;
    let mut current = state.0.lock().map_err(|_| RestoreError::Canceled)?;
    let Some(active) = current.as_mut().filter(|active| active.id == attempt) else {
        revoke(Some(passport));
        return Err(RestoreError::Canceled);
    };
    if matches!(&entries, Ok(entries) if !entries.is_empty()) {
        active.passport = Some(passport);
    } else {
        *current = None;
        revoke(Some(passport));
    }
    entries
}

#[tauri::command]
pub async fn restore_hutao_wishes(
    state: State<'_, RestoreState>,
    storage: State<'_, Storage>,
    attempt: String,
    uids: Vec<u64>,
    items: HashMap<u32, ItemMeta>,
) -> Result<Vec<Restored>, RestoreError> {
    let selected: HashSet<_> = uids.iter().copied().collect();
    if uids.is_empty()
        || uids.len() > 100
        || selected.len() != uids.len()
        || uids
            .iter()
            .any(|&uid| !(100_000_000..=9_999_999_999).contains(&uid))
    {
        return Err(RestoreError::InvalidSelection);
    }
    let passport = state
        .0
        .lock()
        .map_err(|_| RestoreError::Canceled)?
        .as_ref()
        .filter(|active| active.id == attempt)
        .and_then(|active| active.passport.clone())
        .ok_or(RestoreError::Canceled)?;
    let batches = {
        let download = passport.download(&uids).await?;
        parse_backup(download.as_ref(), selected, &items)?
    };
    let imports = batches
        .iter()
        .map(|(uid, rows)| (*uid, rows.as_slice()))
        .collect::<Vec<_>>();

    // Cancel and commit are mutually exclusive. The network and parsing run
    // before taking either the session lock or the storage lock.
    let mut current = state.0.lock().map_err(|_| RestoreError::Canceled)?;
    if !current
        .as_ref()
        .and_then(|active| active.passport.as_ref())
        .is_some_and(|active| Arc::ptr_eq(active, &passport))
    {
        return Err(RestoreError::Canceled);
    }
    let (counts, _) = storage
        .with_db(|db| db.import_hutao("HutaoCloud", now_ms(), &imports, &[]))
        .map_err(|_| RestoreError::Storage)?;
    *current = None;
    drop(current);
    revoke(Some(passport));

    Ok(batches
        .into_iter()
        .zip(counts)
        .map(|((uid, rows), added)| Restored {
            uid,
            added,
            known: rows.len() - added,
            unknown_items: rows.iter().filter(|wish| wish.rank == 0).count(),
        })
        .collect())
}

#[tauri::command]
pub async fn cancel_hutao_restore(
    state: State<'_, RestoreState>,
    attempt: String,
) -> Result<(), RestoreError> {
    revoke(state.take(&attempt)?.and_then(|attempt| attempt.passport));
    Ok(())
}

impl RestoreState {
    fn take(&self, id: &str) -> Result<Option<Attempt>, RestoreError> {
        let mut current = self.0.lock().map_err(|_| RestoreError::Canceled)?;
        if current.as_ref().is_some_and(|attempt| attempt.id == id) {
            return Ok(current.take());
        }
        Ok(None)
    }
}

fn revoke(passport: Option<Arc<Passport>>) {
    if let Some(passport) = passport {
        tauri::async_runtime::spawn(async move {
            let _ = post_json(
                passport
                    .client
                    .post(format!("{HOMA}/Passport/v2/RevokeToken"))
                    .bearer_auth(&passport.access_token)
                    .timeout(Duration::from_secs(5)),
                json!({ "DeviceId": passport.encrypted_device_id }),
            )
            .send()
            .await;
        });
    }
}

struct LoginRequest {
    client: Client,
    device_id: String,
    encrypted_device_id: String,
    credentials: Value,
}

impl Passport {
    fn login_request(email: String, password: String) -> Result<LoginRequest, RestoreError> {
        let email = email.trim();
        if email.is_empty() || password.is_empty() {
            return Err(RestoreError::InvalidCredentials);
        }
        let key = STANDARD
            .decode(PASSPORT_KEY)
            .map_err(|_| RestoreError::ServiceUnavailable)?;
        let key = RsaPublicKey::from_public_key_der(&key)
            .map_err(|_| RestoreError::ServiceUnavailable)?;
        let encrypt = |text: &str| {
            key.encrypt(&mut OsRng, Oaep::new::<Sha1>(), text.as_bytes())
                .map(|bytes| STANDARD.encode(bytes))
                .map_err(|_| RestoreError::InvalidCredentials)
        };
        let credentials = json!({ "UserName": encrypt(email)?, "Password": encrypt(&password)? });
        drop(password);
        let mut random = [0; 16];
        OsRng
            .try_fill_bytes(&mut random)
            .map_err(|_| RestoreError::ServiceUnavailable)?;
        let device_id = URL_SAFE_NO_PAD.encode(random);
        let encrypted_device_id = encrypt(&device_id)?;
        let _ = rustls::crypto::ring::default_provider().install_default();
        let client = Client::builder()
            .https_only(true)
            .redirect(Policy::none())
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(|_| RestoreError::ServiceUnavailable)?;
        Ok(LoginRequest {
            client,
            device_id,
            encrypted_device_id,
            credentials,
        })
    }

    async fn login(login: LoginRequest) -> Result<Self, RestoreError> {
        let request = login
            .client
            .post(format!("{HOMA}/Passport/v2/Login"))
            .header("x-hutao-device-id", login.device_id)
            .header("x-hutao-device-name", "Moongazer");
        let (status, bytes) = response(post_json(request, login.credentials)).await?;
        let data: LoginData =
            read_envelope(status, bytes.as_ref(), RestoreError::InvalidCredentials)?;
        if data.access_token.is_empty() {
            return Err(RestoreError::ServiceUnavailable);
        }
        Ok(Self {
            client: login.client,
            access_token: data.access_token,
            encrypted_device_id: login.encrypted_device_id,
        })
    }

    async fn entries(&self) -> Result<Vec<BackupEntry>, RestoreError> {
        let request = self
            .client
            .get(format!("{HOMA}/GachaLog/Restore/Entries"))
            .bearer_auth(&self.access_token);
        let (status, bytes) = response(request).await?;
        let entries: Vec<CloudEntry> =
            read_envelope(status, bytes.as_ref(), RestoreError::SessionExpired)?;
        entries
            .into_iter()
            .map(|entry| {
                let uid = parse_uid(&entry.uid).ok_or(RestoreError::InvalidBackup)?;
                Ok(BackupEntry {
                    uid,
                    item_count: entry.item_count,
                })
            })
            .collect()
    }

    async fn download(&self, uids: &[u64]) -> Result<impl AsRef<[u8]>, RestoreError> {
        let request = self
            .client
            .post(format!("{HOMA}/GachaLog/Restore/Download"))
            .bearer_auth(&self.access_token)
            .timeout(Duration::from_secs(120));
        let uids = uids.iter().map(u64::to_string).collect::<Vec<_>>();
        let (status, bytes) = response(post_json(request, json!({ "Uids": uids }))).await?;
        if status == StatusCode::UNAUTHORIZED {
            return Err(RestoreError::SessionExpired);
        }
        if status == StatusCode::FORBIDDEN || status == StatusCode::BAD_REQUEST {
            return Err(RestoreError::InvalidSelection);
        }
        if status == StatusCode::UNPROCESSABLE_ENTITY {
            return Err(RestoreError::InvalidBackup);
        }
        if !status.is_success() {
            return Err(RestoreError::ServiceUnavailable);
        }
        if let Ok(fault) = serde_json::from_slice::<Envelope<serde::de::IgnoredAny>>(bytes.as_ref())
        {
            return Err(business_error(fault.retcode, RestoreError::SessionExpired));
        }
        Ok(bytes)
    }
}

fn post_json(request: RequestBuilder, body: Value) -> RequestBuilder {
    request
        .header(CONTENT_TYPE, "application/json")
        .body(body.to_string())
}

async fn response(request: RequestBuilder) -> Result<(StatusCode, impl AsRef<[u8]>), RestoreError> {
    let response = request
        .send()
        .await
        .map_err(|_| RestoreError::ServiceUnavailable)?;
    let status = response.status();
    let bytes = response
        .bytes()
        .await
        .map_err(|_| RestoreError::ServiceUnavailable)?;
    Ok((status, bytes))
}

fn read_envelope<T: DeserializeOwned>(
    status: StatusCode,
    bytes: &[u8],
    login_error: RestoreError,
) -> Result<T, RestoreError> {
    if status == StatusCode::UNAUTHORIZED {
        return Err(login_error);
    }
    if !status.is_success() {
        return Err(RestoreError::ServiceUnavailable);
    }
    let envelope: Envelope<T> =
        serde_json::from_slice(bytes).map_err(|_| RestoreError::ServiceUnavailable)?;
    if envelope.retcode != 0 {
        return Err(business_error(envelope.retcode, login_error));
    }
    envelope.data.ok_or(RestoreError::ServiceUnavailable)
}

fn business_error(code: i32, login_error: RestoreError) -> RestoreError {
    if code == LOGIN_FAILED {
        login_error
    } else {
        RestoreError::ServiceUnavailable
    }
}

#[derive(Deserialize)]
struct Backup {
    info: BackupInfo,
    hk4e: Vec<BackupAccount>,
}

#[derive(Deserialize)]
struct BackupInfo {
    version: String,
}

#[derive(Deserialize)]
struct BackupAccount {
    uid: String,
    timezone: i32,
    list: Vec<BackupWish>,
}

#[derive(Deserialize)]
struct BackupWish {
    id: String,
    gacha_type: String,
    item_id: String,
    time: String,
}

fn parse_uid(uid: &str) -> Option<u64> {
    let number = uid.parse().ok()?;
    if !(100_000_000..=9_999_999_999).contains(&number)
        || uid.starts_with('0')
        || !uid.bytes().all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    Some(number)
}

fn parse_backup(
    bytes: &[u8],
    mut selected: HashSet<u64>,
    items: &HashMap<u32, ItemMeta>,
) -> Result<Vec<(u64, Vec<Wish>)>, RestoreError> {
    let invalid = RestoreError::InvalidBackup;
    let backup: Backup = serde_json::from_slice(bytes).map_err(|_| invalid)?;
    if backup.info.version != "v4.1" || backup.hk4e.len() != selected.len() {
        return Err(invalid);
    }
    backup
        .hk4e
        .into_iter()
        .map(|account| {
            let uid = parse_uid(&account.uid).ok_or(invalid)?;
            if !selected.remove(&uid) || account.timezone != 0 || account.list.is_empty() {
                return Err(invalid);
            }
            let wishes = account
                .list
                .into_iter()
                .map(|entry| {
                    let id = entry
                        .id
                        .parse::<i64>()
                        .ok()
                        .filter(|&id| id > 0)
                        .ok_or(invalid)?;
                    let gacha_type = entry
                        .gacha_type
                        .parse()
                        .ok()
                        .filter(|kind| GACHA_TYPES.contains(kind))
                        .ok_or(invalid)?;
                    let item_id = entry
                        .item_id
                        .parse()
                        .ok()
                        .filter(|&id| id > 0)
                        .ok_or(invalid)?;
                    let time = NaiveDateTime::parse_from_str(&entry.time, "%Y-%m-%d %H:%M:%S")
                        .map_err(|_| invalid)?
                        .and_utc()
                        .timestamp_millis();
                    let (name, item_type, rank) = ItemMeta::fields(items.get(&item_id));
                    Ok(Wish {
                        id: id as u64,
                        gacha_type,
                        item_id,
                        name,
                        item_type,
                        rank,
                        time,
                    })
                })
                .collect::<Result<Vec<_>, _>>()?;
            Ok((uid, wishes))
        })
        .collect()
}

#[cfg(test)]
mod tests;
