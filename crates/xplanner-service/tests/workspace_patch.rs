use xplanner_domain::{CreateWorkspaceInput, PatchWorkspaceInput};
use xplanner_service::{AppConfig, AppService, SetupOwnerInput};

#[test]
fn patch_workspace_clears_nullable_icon_and_image_url_via_explicit_json_null(
) -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let mut cfg = AppConfig::default();
    cfg.database.sqlite.path = dir.path().join("xplanflow.db");
    cfg.storage.local.root_dir = dir.path().join("uploads");
    cfg.auth.jwt_secret_file = dir.path().join("secrets").join("jwt.key");
    cfg.auth.jwt_secret_env = "XPLAN_TEST_UNSET_JWT_SECRET_ENV".to_string();
    let svc = AppService::from_config(cfg)?;
    svc.storage().migrate()?;

    let owner = svc.setup_initial_owner(SetupOwnerInput {
        email: "owner@abc.test".to_string(),
        password: "Password123!".to_string(),
        display_name: "Owner".to_string(),
        workspace_name: Some("Default".to_string()),
        device_label: None,
        ip_address: None,
    })?;

    let ws = svc.create_workspace(
        &owner.user.id,
        &CreateWorkspaceInput {
            name: "Custom WS".to_string(),
            description: Some("Desc".to_string()),
            icon: Some("rocket".to_string()),
            color: Some("#3b6fe0".to_string()),
            image_url: Some("data:image/jpeg;base64,abc".to_string()),
            template: Some("empty".to_string()),
        },
        None,
    )?;
    if ws.icon.as_deref() != Some("rocket") {
        return Err(format!("expected icon rocket, got {:?}", ws.icon).into());
    }
    if ws.image_url.as_deref() != Some("data:image/jpeg;base64,abc") {
        return Err(format!("expected image_url, got {:?}", ws.image_url).into());
    }

    let patch: PatchWorkspaceInput =
        serde_json::from_str(r##"{"icon":null,"imageUrl":null,"color":"#737880"}"##)?;
    let updated = svc.patch_workspace(&owner.user.id, &ws.id, &patch, None)?;
    if updated.icon.is_some() {
        return Err(format!("expected icon cleared, got {:?}", updated.icon).into());
    }
    if updated.image_url.is_some() {
        return Err(format!("expected image_url cleared, got {:?}", updated.image_url).into());
    }
    if updated.color.as_deref() != Some("#737880") {
        return Err(format!("expected color #737880, got {:?}", updated.color).into());
    }
    if updated.description.as_deref() != Some("Desc") {
        return Err(format!(
            "expected description preserved, got {:?}",
            updated.description
        )
        .into());
    }
    Ok(())
}
