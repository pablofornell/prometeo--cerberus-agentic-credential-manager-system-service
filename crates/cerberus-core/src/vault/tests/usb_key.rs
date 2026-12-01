//! USB access keys: slots, unlock, back-off, audit and the upgrade of an old vault (ADR-0035).

use cerberus_crypto::UsbKey;
use cerberus_store::SlotKind;
use cerberus_types::{KeySlotId, LockReason, OperatorRole, VaultStateKind};

use super::fixture::*;
use crate::admin::{AuditEntry, AuditQuery};
use crate::context::OperatorContext;
use crate::error::CoreError;
use crate::vault::KeyCustody;

async fn events(fixture: &Fixture, ctx: &OperatorContext, kind: &str) -> Vec<AuditEntry> {
    fixture
        .service
        .audit_query(
            ctx,
            AuditQuery {
                from: None,
                to: None,
                event_type: Some(kind.to_owned()),
                agent_id: None,
                item_id: None,
                outcome: None,
                before_seq: None,
                limit: 100,
                text: None,
            },
        )
        .await
        .unwrap()
}

#[tokio::test]
async fn a_usb_key_unlocks_as_owner_and_is_listed_while_sealed() {
    let (fixture, created, ctx) = Fixture::created().await;
    let service = &fixture.service;
    let new = service
        .add_usb_key(&ctx, "Blue stick".to_owned())
        .await
        .unwrap();
    assert_eq!(new.vault_id, service.vault_id().await.unwrap());
    assert!(service.status().await.header_ok);
    service.lock(LockReason::Manual).await.unwrap();

    // The list works while sealed, and the USB slot is no operator.
    let listed = service.list_usb_keys().await.unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(
        (listed[0].id, listed[0].label.as_str()),
        (new.id, "Blue stick")
    );
    let operators = service.list_operators().await.unwrap();
    assert_eq!(operators.len(), 1);
    assert_eq!(operators[0].id, created.owner_id);

    // The key as the key file holds it.
    let key = UsbKey::parse(new.key.to_text().expose_secret()).unwrap();
    let opened = service.unlock_with_usb_key(new.id, key).await.unwrap();
    assert_eq!(opened.role, OperatorRole::Owner);
    assert_eq!(opened.operator_id, new.id);
    let session = service.status().await.session.unwrap();
    assert!(!session.via_recovery);
    assert_eq!(session.operator_id, new.id);
    assert!(
        service.status().await.header_ok,
        "the header MAC still holds"
    );
    assert_eq!(service.store().header().await.unwrap().failed_unlocks, 0);
    let listed = service.list_usb_keys().await.unwrap();
    assert!(listed[0].last_unlock_at.is_some());

    // A USB session has no phrase to change, and it cannot manage keys (see the next test).
    assert!(matches!(
        service
            .change_phrase(&opened, phrase(OWNER_PHRASE), phrase(NEW_PHRASE))
            .await,
        Err(CoreError::Conflict)
    ));
    assert!(matches!(
        service.remove_usb_key(&opened, new.id).await,
        Err(CoreError::PhraseRequired)
    ));
    assert!(session.via_usb);

    let unlocked = events(&fixture, &opened, "vault.unlock_usb").await;
    assert_eq!(unlocked.len(), 1);
    assert_eq!(
        unlocked[0].event.actor.id.as_deref(),
        Some(new.id.to_string().as_str())
    );
    assert!(events(&fixture, &opened, "vault.unlock").await.is_empty());
}

#[tokio::test]
async fn a_wrong_usb_key_counts_in_the_back_off_and_the_audit() {
    let (fixture, _created, ctx) = Fixture::created().await;
    let service = &fixture.service;
    let new = service
        .add_usb_key(&ctx, "Blue stick".to_owned())
        .await
        .unwrap();
    service.lock(LockReason::Manual).await.unwrap();

    for expected in 1..=5 {
        let wrong = service
            .unlock_with_usb_key(new.id, UsbKey::generate().unwrap())
            .await;
        assert!(matches!(wrong, Err(CoreError::BadCredentials)));
        assert_eq!(
            service.store().header().await.unwrap().failed_unlocks,
            expected
        );
        assert_eq!(service.state(), VaultStateKind::Sealed);
    }
    // After 5 failures the right key is refused too, and the KDF does not run.
    assert!(matches!(
        service
            .unlock_with_usb_key(
                new.id,
                UsbKey::parse(new.key.to_text().expose_secret()).unwrap()
            )
            .await,
        Err(CoreError::UnlockBackoff {
            retry_after_seconds: 1
        })
    ));
    fixture.advance(1);
    let right = UsbKey::parse(new.key.to_text().expose_secret()).unwrap();
    let opened = service.unlock_with_usb_key(new.id, right).await.unwrap();
    assert_eq!(service.store().header().await.unwrap().failed_unlocks, 0);
    // The five failures wait in the pending list and joined the chain at this unlock.
    let failed = events(&fixture, &opened, "vault.unlock_failed").await;
    assert_eq!(failed.len(), 5);
}

#[tokio::test]
async fn an_unknown_slot_and_a_slot_of_another_kind_are_failed_tries() {
    let (fixture, created, ctx) = Fixture::created().await;
    let service = &fixture.service;
    let new = service
        .add_usb_key(&ctx, "Blue stick".to_owned())
        .await
        .unwrap();
    let recovery = service
        .store()
        .key_slots()
        .await
        .unwrap()
        .into_iter()
        .find(|row| row.kind == SlotKind::Recovery)
        .unwrap();
    service.lock(LockReason::Manual).await.unwrap();
    for slot in [KeySlotId::generate(), created.owner_id, recovery.id] {
        let key = UsbKey::parse(new.key.to_text().expose_secret()).unwrap();
        assert!(matches!(
            service.unlock_with_usb_key(slot, key).await,
            Err(CoreError::BadCredentials)
        ));
    }
    assert_eq!(service.store().header().await.unwrap().failed_unlocks, 3);
    // The USB slot ID does not open with a phrase or the recovery key either.
    assert!(matches!(
        service
            .unlock_with_phrase(new.id, phrase(OWNER_PHRASE))
            .await,
        Err(CoreError::BadCredentials)
    ));
}

#[tokio::test]
async fn removing_a_usb_key_makes_the_stick_useless() {
    let (fixture, _created, ctx) = Fixture::created().await;
    let service = &fixture.service;
    let lost = service
        .add_usb_key(&ctx, "Lost stick".to_owned())
        .await
        .unwrap();
    let kept = service
        .add_usb_key(&ctx, "Kept stick".to_owned())
        .await
        .unwrap();
    service.remove_usb_key(&ctx, lost.id).await.unwrap();
    assert!(matches!(
        service.remove_usb_key(&ctx, lost.id).await,
        Err(CoreError::NotFound)
    ));
    // Not an operator slot: remove_usb_key refuses other kinds.
    assert!(matches!(
        service.remove_usb_key(&ctx, ctx.operator_id).await,
        Err(CoreError::NotFound)
    ));
    assert!(service.status().await.header_ok);
    service.lock(LockReason::Manual).await.unwrap();

    let key = UsbKey::parse(lost.key.to_text().expose_secret()).unwrap();
    assert!(matches!(
        service.unlock_with_usb_key(lost.id, key).await,
        Err(CoreError::BadCredentials)
    ));
    let key = UsbKey::parse(kept.key.to_text().expose_secret()).unwrap();
    let opened = service.unlock_with_usb_key(kept.id, key).await.unwrap();
    assert!(service.status().await.header_ok);
    let removed = events(&fixture, &opened, "usb_key.remove").await;
    assert_eq!(removed.len(), 1);
    assert_eq!(
        removed[0].event.target.as_ref().map(|t| t.id.as_str()),
        Some(lost.id.to_string().as_str())
    );
    assert_eq!(events(&fixture, &opened, "usb_key.create").await.len(), 2);
    let listed = service.list_usb_keys().await.unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].id, kept.id);
}

#[tokio::test]
async fn only_an_owner_adds_or_removes_and_labels_are_checked() {
    let (fixture, _created, ctx) = Fixture::created().await;
    let service = &fixture.service;
    let operator = service
        .add_operator(
            &ctx,
            "Viewer".to_owned(),
            OperatorRole::Viewer,
            phrase(SECOND_PHRASE),
        )
        .await
        .unwrap();
    let new = service
        .add_usb_key(&ctx, "Blue stick".to_owned())
        .await
        .unwrap();
    let duplicate = service.add_usb_key(&ctx, "Blue stick".to_owned()).await;
    assert!(matches!(duplicate, Err(CoreError::Validation(p)) if p[0].field == "label"));
    let empty = service.add_usb_key(&ctx, "  ".to_owned()).await;
    assert!(matches!(empty, Err(CoreError::Validation(p)) if p[0].field == "label"));
    let long = service.add_usb_key(&ctx, "x".repeat(65)).await;
    assert!(matches!(long, Err(CoreError::Validation(p)) if p[0].field == "label"));

    service.lock(LockReason::Manual).await.unwrap();
    let viewer = service
        .unlock_with_phrase(operator, phrase(SECOND_PHRASE))
        .await
        .unwrap();
    assert!(matches!(
        service.add_usb_key(&viewer, "Other".to_owned()).await,
        Err(CoreError::RoleNotAllowed)
    ));
    assert!(matches!(
        service.remove_usb_key(&viewer, new.id).await,
        Err(CoreError::RoleNotAllowed)
    ));
    service.lock(LockReason::Manual).await.unwrap();
    assert!(matches!(
        service.add_usb_key(&viewer, "Other".to_owned()).await,
        Err(CoreError::Locked)
    ));
}

#[tokio::test]
async fn the_number_of_usb_keys_is_bounded() {
    let (fixture, _created, ctx) = Fixture::created().await;
    let service = &fixture.service;
    for n in 0..16 {
        service
            .add_usb_key(&ctx, format!("Stick {n}"))
            .await
            .unwrap();
    }
    let more = service.add_usb_key(&ctx, "One too many".to_owned()).await;
    assert!(matches!(more, Err(CoreError::Validation(p)) if p[0].field == "label"));
    assert_eq!(service.list_usb_keys().await.unwrap().len(), 16);
}

/// ADR-0035 point 6: whoever finds a lost stick must not be able to make a credential that outlives
/// the removal of its slot, or to weaken the protection. Every one of these succeeded for a USB
/// session before the fix.
#[tokio::test]
async fn a_usb_session_cannot_manage_credentials_or_weaken_protection() {
    let (fixture, created, ctx) = Fixture::created().await;
    let service = &fixture.service;
    let stick = service
        .add_usb_key(&ctx, "Blue stick".to_owned())
        .await
        .unwrap();
    let other = service
        .add_usb_key(&ctx, "Red stick".to_owned())
        .await
        .unwrap();
    let operator = service
        .add_operator(
            &ctx,
            "Second".to_owned(),
            OperatorRole::Operator,
            phrase(SECOND_PHRASE),
        )
        .await
        .unwrap();
    service.lock(LockReason::Manual).await.unwrap();
    let key = UsbKey::parse(stick.key.to_text().expose_secret()).unwrap();
    let usb = service.unlock_with_usb_key(stick.id, key).await.unwrap();
    assert_eq!(usb.role, OperatorRole::Owner);

    let refused = |result: Result<(), CoreError>| {
        assert!(
            matches!(result, Err(CoreError::PhraseRequired)),
            "{result:?}"
        );
    };
    refused(
        service
            .add_operator(
                &usb,
                "Intruder".to_owned(),
                OperatorRole::Owner,
                phrase(NEW_PHRASE),
            )
            .await
            .map(|_| ()),
    );
    refused(service.remove_operator(&usb, operator).await);
    refused(
        service
            .set_operator_role(&usb, created.owner_id, OperatorRole::Viewer)
            .await,
    );
    refused(service.rotate_recovery_key(&usb).await.map(|_| ()));
    refused(
        service
            .add_usb_key(&usb, "Copy".to_owned())
            .await
            .map(|_| ()),
    );
    refused(service.remove_usb_key(&usb, other.id).await);
    refused(
        service
            .settings_set(&usb, "idle_lock_seconds", serde_json::json!(86_400))
            .await
            .map(|_| ()),
    );
    refused(
        service
            .tls_custom_store(
                &usb,
                &[vec![1, 2, 3]],
                &cerberus_crypto::SecretBytes::new(vec![4]),
            )
            .await,
    );
    refused(service.tls_custom_clear(&usb).await.map(|_| ()));

    // Nothing changed, and the session still reads and works as before.
    assert_eq!(service.list_operators().await.unwrap().len(), 2);
    assert_eq!(service.list_usb_keys().await.unwrap().len(), 2);
    assert!(service.status().await.header_ok);
    service.settings_get(&usb).await.unwrap();

    // The owner, unlocked with the phrase, still does all of it.
    service.lock(LockReason::Manual).await.unwrap();
    let owner = service
        .unlock_with_phrase(created.owner_id, phrase(OWNER_PHRASE))
        .await
        .unwrap();
    service.remove_usb_key(&owner, other.id).await.unwrap();
    service
        .settings_set(&owner, "idle_lock_seconds", serde_json::json!(3600))
        .await
        .unwrap();
}

#[tokio::test]
async fn removing_a_usb_key_checkpoints_the_wal() {
    // The removed wrapped VMK must not stay in the -wal file.
    let (fixture, _created, ctx) = Fixture::created().await;
    let service = &fixture.service;
    let stick = service
        .add_usb_key(&ctx, "Blue stick".to_owned())
        .await
        .unwrap();
    let wal = {
        let mut name = fixture.path.clone().into_os_string();
        name.push("-wal");
        std::path::PathBuf::from(name)
    };
    service.remove_usb_key(&ctx, stick.id).await.unwrap();
    assert!(
        std::fs::metadata(&wal).map_or(true, |meta| meta.len() == 0),
        "the WAL is empty after the removal"
    );
}
