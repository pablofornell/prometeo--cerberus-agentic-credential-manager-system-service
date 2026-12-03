//! `my_access`: `GET /v1/access`.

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
        .my_access(&call.ctx)
        .await
        .map_err(|error| call.fail(error))?;
    Ok(Output::plain(to_value(
        call,
        &convert::access_response(view),
    )?))
}
