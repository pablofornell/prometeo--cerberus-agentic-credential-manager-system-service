//! `delete_credential`: `DELETE /v1/credentials/{id}`.

use cerberus_api::ApiError;
use cerberus_types::ItemId;
use rmcp::model::JsonObject;
use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;

use crate::call::{Call, Output};

/// Fuzz entry point: true when `arguments` parse as this tool's input.
pub(super) fn arguments_parse(arguments: JsonObject) -> bool {
    serde_json::from_value::<Input>(serde_json::Value::Object(arguments)).is_ok()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    id: Uuid,
}

pub async fn run(call: &Call, arguments: JsonObject) -> Result<Output, ApiError> {
    let input: Input = call.parse(arguments)?;
    call.api
        .delete_item(&call.ctx, ItemId::from_uuid(input.id))
        .await
        .map_err(|error| call.fail(error))?;
    Ok(Output::plain(json!({ "id": input.id, "deleted": true })))
}
