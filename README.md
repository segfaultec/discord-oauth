# discord-oauth

A simple program to allow logging into NGINX services with discord, allowing a list of user IDs and denying others.

Was written for my personal use and is not battle tested - don't use this anywhere important.

## Use with NGINX

Designed to work with NGINX's [auth_request](https://nginx.org/en/docs/http/ngx_http_auth_request_module.html#auth_request) option to host otherwise unauthenticated services behind something nicer than basic HTTP username/password authentication.

This program listens for HTTP requests to authenticate, and responds:
    - 401 if the user has not yet authenticated (no cookie)
    - 403 if authentication failed (cookie is set but something went wrong)
    - 200 if authentication succeeded

I've put my personal NGINX config into `./example/nginx-example-config` as a reference.

## Other Setup

Requires a file named `./config.json` to read config data from, such as the discord API details. See `./example/config_example.json` for it's structure.

Creates a file named `./discord-oauth.db` in the current directory to store user sessions. User sessions have no expiry time - this could use the refresh token to reauthenticate with discord, but since this wasn't needed for my purposes I didn't implement it. This file stores user session details and the cookie signing keys, so deleting it will invalidate all user sessions.

Uses [env_logger](https://docs.rs/env_logger/latest/env_logger/), set the environment variable `RUST_LOG=trace` for full logging info.