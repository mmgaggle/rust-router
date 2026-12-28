use crate::config::Protocol;
use http::HeaderMap;

/// Extracts the disposable client token according to the upstream protocol's conventions.
pub fn extract_client_token(
    protocol: Protocol,
    headers: &HeaderMap,
    query: Option<&str>,
) -> Option<String> {
    match protocol {
        Protocol::Anthropic => {
            extract_bearer(headers).or_else(|| header_str(headers, "x-api-key"))
        }
        Protocol::Gemini => header_str(headers, "x-goog-api-key")
            .or_else(|| extract_query_key(query))
            .or_else(|| extract_bearer(headers)),
        Protocol::OpenAi => extract_bearer(headers).or_else(|| header_str(headers, "api-key")),
    }
}

/// Removes `?key=...` on Gemini requests so disposable tokens are never forwarded or logged in URLs,
/// while preserving all other query parameters verbatim.
pub fn filter_query_params(protocol: Protocol, query: Option<&str>) -> Option<String> {
    let q = query?;
    if q.is_empty() {
        return None;
    }
    match protocol {
        Protocol::Gemini => {
            let kept: Vec<&str> = q
                .split('&')
                .filter(|pair| {
                    let k = pair.split('=').next().unwrap_or("");
                    !k.eq_ignore_ascii_case("key")
                })
                .collect();
            if kept.is_empty() {
                None
            } else {
                Some(kept.join("&"))
            }
        }
        Protocol::Anthropic | Protocol::OpenAi => Some(q.to_string()),
    }
}

fn extract_bearer(headers: &HeaderMap) -> Option<String> {
    let val = headers.get(http::header::AUTHORIZATION)?.to_str().ok()?;
    let trimmed = val.trim();
    if let Some(rest) = trimmed
        .strip_prefix("Bearer ")
        .or_else(|| trimmed.strip_prefix("bearer "))
    {
        let tok = rest.trim();
        if !tok.is_empty() {
            return Some(tok.to_string());
        }
    }
    None
}

fn header_str(headers: &HeaderMap, name: &str) -> Option<String> {
    let v = headers.get(name)?.to_str().ok()?.trim();
    if v.is_empty() {
        None
    } else {
        Some(v.to_string())
    }
}

fn extract_query_key(query: Option<&str>) -> Option<String> {
    let q = query?;
    for pair in q.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k.eq_ignore_ascii_case("key") && !v.is_empty() {
                return Some(v.to_string());
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderValue;

    #[test]
    fn extracts_anthropic_bearer_before_x_api_key() {
        let mut h = HeaderMap::new();
        h.insert("authorization", HeaderValue::from_static("Bearer rr_bearer"));
        h.insert("x-api-key", HeaderValue::from_static("rr_apikey"));
        assert_eq!(
            extract_client_token(Protocol::Anthropic, &h, None).as_deref(),
            Some("rr_bearer")
        );
    }

    #[test]
    fn extracts_and_strips_gemini_query_key() {
        let h = HeaderMap::new();
        let q = Some("alt=sse&key=rr_gem_123&prettyPrint=false");
        assert_eq!(
            extract_client_token(Protocol::Gemini, &h, q).as_deref(),
            Some("rr_gem_123")
        );
        assert_eq!(
            filter_query_params(Protocol::Gemini, q).as_deref(),
            Some("alt=sse&prettyPrint=false")
        );
    }

    #[test]
    fn preserves_non_gemini_query_params() {
        let q = Some("key=keep_me&beta=true");
        assert_eq!(
            filter_query_params(Protocol::Anthropic, q).as_deref(),
            Some("key=keep_me&beta=true")
        );
    }
}
