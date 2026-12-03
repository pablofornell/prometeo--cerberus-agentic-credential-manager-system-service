//! `update_credential`: `PATCH /v1/credentials/{id}`.

use cerberus_api::{ApiError, convert};
use cerberus_core::CoreError;
use cerberus_types::wire::{
    Environment, ItemKind, SecretPayload, UPDATE_REFUSED_MESSAGE, UpdateItemRequest,
};
use cerberus_types::{FieldProblem, ItemId};
use rmcp::model::JsonObject;
use serde::Deserialize;
use serde_json::Value;
use uuid::Uuid;

use super::store::payload_json;
use super::to_value;
use crate::call::{Call, Output};

/// Fuzz entry point: true when `arguments` parse as this tool's input.
pub(super) fn arguments_parse(arguments: JsonObject) -> bool {
    serde_json::from_value::<Input>(serde_json::Value::Object(arguments)).is_ok()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    id: Uuid,
    workspace: Option<String>,
    title: Option<String>,
    description: Option<String>,
    environment: Option<Environment>,
    role_label: Option<String>,
    category: Option<String>,
    tags: Option<Vec<String>>,
    target: Option<String>,
    ttl_seconds: Option<u32>,
    kind: Option<ItemKind>,
    value: Option<Value>,
}

pub async fn run(call: &Call, arguments: JsonObject) -> Result<Output, ApiError> {
    let input: Input = call.parse(arguments)?;
    let invalid = || call.refuse(cerberus_types::ErrorCode::InvalidRequest);
    let payload = match (input.value, input.kind) {
        (None, _) => None,
        (Some(_), None) => {
            return Err(call.fail(CoreError::Validation(vec![FieldProblem {
                field: "kind".to_owned(),
                problem: "is required with value and must be the kind of the item".to_owned(),
            }])));
        }
        (Some(value), Some(kind)) => {
            let json = payload_json(kind, value).ok_or_else(invalid)?;
            Some(serde_json::from_value::<SecretPayload>(json).map_err(|_| invalid())?)
        }
    };
    let request = UpdateItemRequest {
        workspace: input.workspace,
        title: input.title,
        description: input.description,
        environment: input.environment,
        role_label: input.role_label,
        category: input.category,
        tags: input.tags,
        target: input.target,
        ttl_seconds: input.ttl_seconds,
        payload,
    };
    let updated = call
        .api
        .update_item(
            &call.ctx,
            ItemId::from_uuid(input.id),
            convert::update_item_input(request),
        )
        .await
        .map_err(|error| {
            call.fail(error)
                .with_forbidden_message(UPDATE_REFUSED_MESSAGE)
        })?;
    Ok(Output::plain(to_value(
        call,
        &convert::created_item(updated),
    )?))
}
