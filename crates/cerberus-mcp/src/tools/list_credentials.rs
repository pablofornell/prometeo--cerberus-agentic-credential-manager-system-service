//! `list_credentials`: `GET /v1/credentials` with the filters of the catalog.

use cerberus_api::{ApiError, convert};
use cerberus_core::agent_api::CatalogQuery;
use cerberus_types::wire::{Environment, ItemKind};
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
struct Input {
    workspace: Option<String>,
    environment: Option<Environment>,
    kind: Option<ItemKind>,
    category: Option<String>,
    tag: Option<String>,
    q: Option<String>,
    limit: Option<u32>,
    cursor: Option<String>,
}

pub async fn run(call: &Call, arguments: JsonObject) -> Result<Output, ApiError> {
    let input: Input = call.parse(arguments)?;
    let page = call
        .api
        .catalog(
            &call.ctx,
            CatalogQuery {
                workspace: input.workspace,
                environment: input.environment.map(Into::into),
                kind: input.kind.map(Into::into),
                category: input.category,
                tag: input.tag,
                q: input.q,
                limit: input.limit,
                cursor: input.cursor,
            },
        )
        .await
        .map_err(|error| call.fail(error))?;
    Ok(Output::plain(to_value(call, &convert::catalog_page(page))?))
}
