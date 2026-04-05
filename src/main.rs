mod database;
mod error;
mod config;

use biscotti::{Processor, ProcessorConfig, RequestCookies, ResponseCookie, ResponseCookies, SameSite, config::CryptoRule};
use database::{OAuthDatabase, PendingAuthData};
use env_logger::Env;
use error::MyResult;
use log::{trace, info};
use serde::{Deserialize, Serialize};

use std::{str::FromStr, sync::Arc, thread, time::{Duration, SystemTime}};

use ascii::AsciiString;
use oauth2::{AccessToken, AuthUrl, AuthorizationCode, ClientId, ClientSecret, CsrfToken, PkceCodeChallenge, RedirectUrl, RevocationUrl, Scope, TokenResponse, TokenUrl, basic::BasicClient};

use reqwest::Url;
use tiny_http::{Header, HeaderField, Method, Request, Response, ResponseBox, Server};

use crate::{database::FinishedAuthData, error::{MyError, MyErrorInternal}};

type OAuthClient = oauth2::Client<oauth2::StandardErrorResponse<oauth2::basic::BasicErrorResponseType>, oauth2::StandardTokenResponse<oauth2::EmptyExtraTokenFields, oauth2::basic::BasicTokenType>, oauth2::StandardTokenIntrospectionResponse<oauth2::EmptyExtraTokenFields, oauth2::basic::BasicTokenType>, oauth2::StandardRevocableToken, oauth2::StandardErrorResponse<oauth2::RevocationErrorResponseType>, oauth2::EndpointSet, oauth2::EndpointNotSet, oauth2::EndpointNotSet, oauth2::EndpointSet, oauth2::EndpointSet>;

fn make_oauth_client() -> MyResult<OAuthClient> {
    let config = config::get_config();

    let client = BasicClient::new(ClientId::new(config.discord_client_id.clone()))
            .set_client_secret(ClientSecret::new(config.discord_client_secret.clone()))
            .set_auth_uri(AuthUrl::new("https://discord.com/oauth2/authorize".to_string()).err_internal()?)
            .set_token_uri(TokenUrl::new("https://discord.com/api/oauth2/token".to_string()).err_internal()?)
            .set_revocation_url(RevocationUrl::new("https://discord.com/api/oauth2/token/revoke".to_string()).err_internal()?)
            .set_redirect_uri(RedirectUrl::new(config.redirect_addr.clone() + "/auth_complete").err_internal()?);

    Ok(client)
}

fn route_oauth_start(request: &Request, _url: &Url, oauth_client: &OAuthClient, db: &OAuthDatabase) -> MyResult<ResponseBox> {

    if *request.method() != Method::Get {
        return Err(MyError::methodnotallowed())
    }

    let (pkce_challenge, pkce_verifier) = PkceCodeChallenge::new_random_sha256();

    let (auth_url, csrf_token) = oauth_client
        .authorize_url(CsrfToken::new_random)
        .add_scope(Scope::new("identify".to_string()))
        .set_pkce_challenge(pkce_challenge)
        .url();

    let response = Response::empty(302)
        .with_header(Header {
            field: HeaderField::from_str("Location").unwrap(),
            value: AsciiString::from_str(auth_url.as_str()).err_internal()?
        })
        .boxed();

    db.push_pending_auth_data(csrf_token.into_secret(), PendingAuthData {
        pkce_verifier
    })?;

    Ok(response)
}

fn route_oauth_complete(request: &Request, url: &Url, oauth_client: &OAuthClient, db: &OAuthDatabase) -> MyResult<ResponseBox> {

    if *request.method() != Method::Get {
        return Err(MyError::methodnotallowed())
    }

    let config = config::get_config();

    let mut query_state: Option<String> = None;
    let mut query_code: Option<String> = None;

    for pair in url.query_pairs() {
        match &*pair.0 {
            "state" => {
                query_state = Some(pair.1.to_string());
            },
            "code" => {
                query_code = Some(pair.1.to_string());
            },
            _ => {}
        }
    };

    let auth_state = query_state.ok_or_else(|| MyError::internal("Oauth response has no \"state\" query parameter"))?;
    let auth_code = query_code.ok_or_else(|| MyError::internal("Oauth response has no \"code\" query parameter"))?;

    let auth_code = AuthorizationCode::new(auth_code);

    let pkce_verifier = db.pop_pending_auth_data(auth_state)?
        .ok_or_else(|| MyError::internal("Failed to find csrf token in pending auth db"))?
        .pkce_verifier;    

    let http_client = reqwest::blocking::ClientBuilder::new()
        .redirect(reqwest::redirect::Policy::none())
        .build().err_internal()?;

    let token_response = oauth_client
        .exchange_code(auth_code)
        .set_pkce_verifier(pkce_verifier)
        .request(&http_client).err_auth()?;
    let auth_token = token_response.access_token();

    let discord_id = DiscordUserId::from_discord_response(auth_token)?;

    let refresh_token = token_response.refresh_token()
        .ok_or_else(|| MyError::internal("Discord did not provide a refresh token"))?
        .clone();
    
    let expiry = token_response.expires_in()
        .ok_or_else(|| MyError::internal("Discord did not provide token expiry time"))?;

    let reauth_time = SystemTime::now() + expiry;

    db.set_finished_auth_data(FinishedAuthData {
        discord_id,
        auth_time: SystemTime::now(),
        refresh_token,
        refresh_time: reauth_time
    })?;

    // todo make once global?
    let mut cookie_config = ProcessorConfig::default();
    cookie_config.crypto_rules.push(CryptoRule {
        cookie_names: vec![config.session_cookie_name.clone()],
        algorithm: biscotti::config::CryptoAlgorithm::Encryption,
        key: db.get_cookie_signing_key()?,
        fallbacks: vec![]
    });
    let cookie_processor = Processor::from(cookie_config);

    let mut cookies = ResponseCookies::new();
    cookies.insert(
        ResponseCookie::new(&config.session_cookie_name, discord_id.to_cookie())
            .make_permanent()
            .set_same_site(SameSite::Strict)
            .set_secure(true)
    );
    let cookie_header = cookies.header_values(&cookie_processor)
        .next()
        .ok_or_else(|| MyError::internal("Failed to create cookie header"))?;

    let redirect_html = format!("<html><head><meta http-equiv=\"refresh\" content=\"0; url={}\" /></head><body>Redirecting...</body></html>", config.redirect_addr);

    let response = Response::from_data(redirect_html)
        .with_header(Header {
            field: HeaderField::from_str("Content-Type").unwrap(),
            value: AsciiString::from_str("text/html").unwrap()
        })
        .with_header(Header {
            field: HeaderField::from_str("Set-Cookie").unwrap(),
            value: AsciiString::from_str(&cookie_header).err_internal()?
        })
        .boxed();

    std::thread::sleep(Duration::from_millis(500));

    Ok(response)
}

fn route_check_auth(request: &Request, _url: &Url, _oauth_client: &OAuthClient, db: &OAuthDatabase) -> MyResult<ResponseBox> {

    let config = config::get_config();

    let headers: Vec<&str> = request.headers().iter()
        .filter_map(|header| {
            if header.field.as_str().to_ascii_lowercase() == "cookie" {
                Some(header.value.as_str())
            } else {
                None
            }
        })
        .collect();

    let mut cookie_config = ProcessorConfig::default();
    cookie_config.crypto_rules.push(CryptoRule {
        cookie_names: vec![config.session_cookie_name.clone()],
        algorithm: biscotti::config::CryptoAlgorithm::Encryption,
        key: db.get_cookie_signing_key()?,
        fallbacks: vec![]
    });

    let cookie_processor = Processor::from(cookie_config);

    let cookies = RequestCookies::parse_headers(headers, &cookie_processor)
        .map_err(|_| {MyError::mustauthorize("Invalid session cookie")})?;

    let session_key = cookies.get(&config.session_cookie_name)
        .ok_or_else(|| MyError::mustauthorize("No session cookie"))?;
    let session_key = DiscordUserId::from_cookie(session_key.value())?;

    let _finished_auth = db.get_finished_auth_data(&session_key)?
        .ok_or_else(|| {MyError::mustauthorize("No auth data")})?;

    // Todo if we want to limit session lifetime on the server, we can do so here
    // Also can reauth with discord if we want

    Ok(Response::empty(200).boxed())
}

// todo move to avoid crate::
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
struct DiscordUserId(u64);

impl DiscordUserId {
    fn to_cookie(self) -> String {
        self.0.to_string()
    }
    fn from_cookie(s: &str) -> MyResult<Self> {
        let inner: u64 = s.parse().err_internal()?;

        if !config::get_config().discord_whitelist.contains(&inner)
        {
            return Err(MyError::auth("Discord id is not in whitelist"));
        }

        Ok(Self(inner))
    }

    fn from_discord_response(auth_token: &AccessToken)-> MyResult<Self> {
        let http_client = reqwest::blocking::ClientBuilder::new()
            .redirect(reqwest::redirect::Policy::none())
            .build().err_internal()?;

        let response = http_client.get("https://discord.com/api/users/@me")
            .bearer_auth(auth_token.secret())
            .send().err_internal()?
            .error_for_status().err_auth()?;

        let data = response.text().err_internal()?;
        let data = json::parse(&data).err_internal()?;
        let discord_id = data["id"].as_str().ok_or_else(|| MyError::internal("Couldn't get id from discord response"))?;
        let discord_id: u64 = discord_id.parse().map_err(|_| MyError::internal("Couldn't parse id from discord response"))?;

        if !config::get_config().discord_whitelist.contains(&discord_id)
        {
            return Err(MyError::auth("Discord id is not in whitelist"));
        }

        Ok(Self(discord_id))
    }
}

fn route(request: &Request, oauth_client: &OAuthClient, db: &OAuthDatabase) -> MyResult<ResponseBox> {

    
    let url = Url::options().base_url(Some(&Url::parse("https://localhost:8080").unwrap()))
        .parse(request.url()).err_invalid()?;

    let path = url.path();
    let response: ResponseBox = match path {
        "/auth_test" => {
            route_check_auth(request, &url, oauth_client, db)?
        }
        "/auth_start" => {
            route_oauth_start(request, &url, oauth_client, db)?
        },
        "/auth_complete" => {
            route_oauth_complete(request, &url, oauth_client, db)?
        }
        _ => {
            return Err(MyError::notfound(format!("Invalid route {}", path)))?;
        }
    };

    Ok(response)
}

fn main() {
    env_logger::Builder::from_env(Env::default().default_filter_or("info")).init();

    config::init_config();

    let config = config::get_config();

    info!("Starting up! Listening on {} with {} threads", config.listen_addr, config.thread_count);

    let server = Server::http(&config.listen_addr).unwrap();
    let server = Arc::new(server);
    let mut guards = Vec::with_capacity(config.thread_count);

    let oauth_client = Arc::new(make_oauth_client().unwrap());

    let db = Arc::new(OAuthDatabase::create().unwrap());
    for thread_id in 0..config.thread_count {
        let server = server.clone();
        let oauth_client = oauth_client.clone();
        let db = db.clone();

        let guard = thread::spawn(move || {

            info!("Listening in new thread id {}", thread_id);

            loop {
                let request = server.recv().unwrap();
            
                trace!("received request! thread:{} method: {:?}, url: {:?}, headers: {:?}",
                    thread_id,
                    request.method(),
                    request.url(),
                    request.headers()
                );
                
                let response: ResponseBox = route(&request, &oauth_client, &db).unwrap_or_else(|err| {
                    trace!("Response error: {:?}", err);

                    if cfg!(debug_assertions) {
                        err.into_debug_response()
                    } else {
                        err.into_response()
                    }
                });

                trace!("sending response! thread:{} statuscode:{}",
                    thread_id,
                    &response.status_code().0);

                let _ = request.respond(response);
            }
        });

        guards.push(guard);
    }

    loop { std::thread::park(); }
}