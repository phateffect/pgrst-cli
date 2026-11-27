pub mod request;

use crate::auth;
use crate::cli::{Interaction, RequestArgs};
use crate::config::Config;
use crate::error::AppError;

pub async fn execute(
    config: &Config,
    request: RequestArgs,
    interaction: Interaction,
    store: &auth::store::TokenStore,
    output: &mut impl std::io::Write,
) -> Result<(), AppError> {
    let resolved = config.resolve(&request.database)?;
    let url = resolved.request_url(&request.path)?;
    let method = request::parse_method(&request.method)?;
    let body = request::read_body(request.data.as_deref(), interaction).await?;
    let headers = request::parse_headers(&request.headers, body.is_some())?;
    let server = config
        .servers
        .get(&resolved.server)
        .ok_or_else(|| AppError::invalid("resolved server is missing"))?;
    let client = request::build_client(server)?;
    let access_token = auth::access_token(config, &resolved, interaction, store).await?;
    let mut builder = client
        .request(method, url)
        .headers(headers)
        .bearer_auth(access_token);
    if let Some(body) = body {
        builder = builder.body(body);
    }
    if let Some(timeout) = request.timeout {
        builder = builder.timeout(std::time::Duration::from_secs(timeout));
    }
    let response = builder
        .send()
        .await
        .map_err(|error| AppError::network(format!("HTTP request failed: {error}")))?;
    let status = request::write_response_to(response, request.include, output).await?;
    if status.is_success() {
        Ok(())
    } else {
        Err(AppError::HttpStatus(status.as_u16()))
    }
}

#[cfg(test)]
pub(crate) mod tests;
