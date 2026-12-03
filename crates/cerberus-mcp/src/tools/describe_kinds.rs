//! `describe_kinds`: `GET /v1/kinds`.

use cerberus_api::{ApiError, convert};
use rmcp::model::JsonObject;
use serde::Deserialize;

use super::to_value;
use crate::call::{Call, Output};

/// Fuzz entry point: true when `arguments` parse as this tool's input.
pub(super) fn arguments_parse(arguments: JsonObject) -> bool {
    serde_json::from_value::<Input>(serde_json::Value::Object(arguments)).is_ok()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {}

pub async fn run(call: &Call, arguments: JsonObject) -> Result<Output, ApiError> {
    let Input {} = call.parse(arguments)?;
    let view = call
        .api
        .describe_kinds(&call.ctx)
        .await
        .map_err(|error| call.fail(error))?;
    Ok(Output::plain(to_value(
        call,
        &convert::kinds_response(view),
    )?))
}
