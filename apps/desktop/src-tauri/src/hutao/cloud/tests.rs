// SPDX-License-Identifier: MIT
// Copyright (c) 2026 DGP-Studio (https://github.com/DGP-Studio)

#![allow(clippy::unwrap_used, reason = "fixture setup and test assertions")]

use super::*;

const BACKUP: &[u8] = br#"{
  "info": { "version": "v4.1" },
  "hk4e": [
    { "uid": "100000001", "timezone": 0, "list": [
      { "id": "9007199254740993", "gacha_type": "400", "uigf_gacha_type": "301", "item_id": "10000002", "time": "2025-01-01 00:30:00" }
    ] },
    { "uid": "100000002", "timezone": 0, "list": [
      { "id": "9007199254740994", "gacha_type": "302", "item_id": "420", "time": "2025-01-01 00:30:00" }
    ] }
  ]
}"#;

#[test]
fn passport_business_denial_is_detected_even_with_http_ok() {
    let body = br#"{"retcode":514002,"message":"login required"}"#;
    for expected in [
        RestoreError::InvalidCredentials,
        RestoreError::SessionExpired,
    ] {
        assert_eq!(
            read_envelope::<Vec<CloudEntry>>(StatusCode::OK, body, expected).err(),
            Some(expected)
        );
    }
    assert_eq!(
        read_envelope::<Vec<CloudEntry>>(StatusCode::NOT_FOUND, b"", RestoreError::SessionExpired)
            .err(),
        Some(RestoreError::ServiceUnavailable),
    );
}

#[test]
fn password_request_uses_passport_key_and_a_fresh_device() {
    let first = Passport::login_request("player@example.test".into(), "fixture".into()).unwrap();
    let second = Passport::login_request("player@example.test".into(), "fixture".into()).unwrap();
    assert_ne!(first.device_id, second.device_id);
    assert_eq!(
        STANDARD
            .decode(first.credentials["UserName"].as_str().unwrap())
            .unwrap()
            .len(),
        256
    );
    assert_eq!(
        STANDARD
            .decode(first.credentials["Password"].as_str().unwrap())
            .unwrap()
            .len(),
        256
    );
    assert_eq!(
        STANDARD.decode(first.encrypted_device_id).unwrap().len(),
        256
    );
}

#[test]
fn restores_all_selected_accounts_and_skips_existing_ids() {
    let items = HashMap::from([(
        10_000_002,
        ItemMeta {
            name: "Test character".into(),
            item_type: "Character".into(),
            rank: 5,
        },
    )]);
    let batches = parse_backup(BACKUP, [100_000_001, 100_000_002].into(), &items).unwrap();
    let imports = batches
        .iter()
        .map(|(uid, rows)| (*uid, rows.as_slice()))
        .collect::<Vec<_>>();
    let mut db = storage::Db::open_in_memory().unwrap();
    assert_eq!(
        db.import_hutao("HutaoCloud", 0, &imports, &[]).unwrap().0,
        [1, 1]
    );
    assert_eq!(
        db.import_hutao("HutaoCloud", 0, &imports, &[]).unwrap().0,
        [0, 0]
    );
    let first = &db.wishes(100_000_001).unwrap()[0];
    assert_eq!(first.id, 9_007_199_254_740_993);
    assert_eq!(first.gacha_type, 400);
    assert_eq!(first.time, 1_735_691_400_000);
    assert_eq!(first.rank, 5);
    assert_eq!(db.wishes(100_000_002).unwrap()[0].rank, 0);
}

#[test]
fn rejects_the_entire_download_if_a_selected_uid_is_missing_or_contains_invalid_data() {
    let items = HashMap::new();
    assert_eq!(
        parse_backup(BACKUP, [100_000_001, 100_000_003].into(), &items).err(),
        Some(RestoreError::InvalidBackup),
    );
    let mut malformed = serde_json::from_slice::<Value>(BACKUP).unwrap();
    malformed["hk4e"][1]["list"][0]["time"] = json!("2025-02-30 12:00:00");
    assert_eq!(
        parse_backup(
            malformed.to_string().as_bytes(),
            [100_000_001, 100_000_002].into(),
            &items
        )
        .err(),
        Some(RestoreError::InvalidBackup),
    );
}
