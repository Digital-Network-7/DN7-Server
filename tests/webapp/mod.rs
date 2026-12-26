//! Dedicated API upstream. All requests exercise the real database and router.
use super::*;

const WEB: &str = "https://app.dn7.cn";
const HOST: &str = "api.dn7.cn";

fn web(method: &str, path: &str) -> Builder {
    Request::builder()
        .method(method)
        .uri(format!("/api/v1/{path}"))
        .header(header::HOST, HOST)
        .header(header::ORIGIN, WEB)
        .header("sec-fetch-site", "same-site")
}

fn options(path: &str, method: &str) -> Builder {
    web("OPTIONS", path).header(header::ACCESS_CONTROL_REQUEST_METHOD, method)
}

fn allowed(reply: &Reply) {
    assert_eq!(reply.headers[header::ACCESS_CONTROL_ALLOW_ORIGIN], WEB);
    assert_eq!(
        reply.headers[header::ACCESS_CONTROL_ALLOW_CREDENTIALS],
        "true"
    );
    assert!(
        reply.headers[header::VARY]
            .to_str()
            .unwrap()
            .contains("Origin")
    );
}

fn denied(reply: &Reply) {
    assert!(
        !reply
            .headers
            .keys()
            .any(|k| k.as_str().starts_with("access-control-"))
    );
    assert!(!reply.headers.contains_key(header::SET_COOKIE));
}

#[tokio::test]
async fn preflight_authorizes_only_actual_route_methods_and_browser_headers() {
    let data = Data::new();
    let (app, _) = dn7_server::webapp_control_plane(&data.0, Default::default())
        .await
        .unwrap();
    for (path, method, names) in [
        ("auth/login", "POST", "content-type"),
        ("devices?after=example", "GET", "X-CSRF-TOKEN"),
        ("devices/123", "PUT", "Content-Type, If-Match, x-csrf-token"),
        (
            "sessions",
            "POST",
            "content-type,idempotency-key,x-csrf-token",
        ),
        (
            "sessions/123",
            "DELETE",
            "x-csrf-token, X-Ticket-Generation",
        ),
    ] {
        let result = empty(
            &app,
            options(path, method).header(header::ACCESS_CONTROL_REQUEST_HEADERS, names),
            204,
        )
        .await;
        allowed(&result);
        assert_eq!(result.headers[header::ACCESS_CONTROL_ALLOW_METHODS], method);
        assert_eq!(
            result.headers[header::ACCESS_CONTROL_ALLOW_HEADERS],
            "Accept, Content-Type, If-Match, X-CSRF-Token, Idempotency-Key, X-Ticket-Generation"
        );
        assert!(!result.headers.contains_key(header::SET_COOKIE));
    }
    for req in [
        web("OPTIONS", "auth/login"),
        options("auth/login", "GET"),
        options("auth/me", "POST"),
        options("devices", "PATCH"),
        options("devices", "HEAD"),
        options("devices", "get"),
        options("devices", "GET").header("access-control-request-private-network", "true"),
        options("devices", "GET").header(header::ACCESS_CONTROL_REQUEST_HEADERS, "Authorization"),
        options("devices", "GET").header(header::ACCESS_CONTROL_REQUEST_HEADERS, "x-csrf-token,*"),
        options("devices", "GET")
            .header(header::ACCESS_CONTROL_REQUEST_HEADERS, "accept,,if-match"),
        options("devices", "GET").header(header::ACCESS_CONTROL_REQUEST_HEADERS, "cookie"),
        options("devices", "GET")
            .header(header::ACCESS_CONTROL_REQUEST_HEADERS, "accept")
            .header(header::ACCESS_CONTROL_REQUEST_HEADERS, "if-match"),
    ] {
        denied(&empty(&app, req, 403).await);
    }
    denied(&empty(&app, options("auth/login?x=1", "POST"), 400).await);
    denied(&empty(&app, options("unknown", "GET"), 404).await);
    denied(&empty(&app, options("auth/register", "POST"), 404).await);
    denied(&empty(&app, options("networks", "GET"), 404).await);
    denied(&empty(&app, options("networks/order", "PUT"), 404).await);
    denied(
        &json_req(
            &app,
            web("POST", "auth/register"),
            credentials("new@example.invalid"),
            404,
        )
        .await,
    );
}

#[tokio::test]
async fn origin_site_and_authority_are_mandatory_even_for_reads_and_preflight() {
    let data = Data::new();
    let (app, _) = dn7_server::webapp_control_plane(&data.0, Default::default())
        .await
        .unwrap();
    for (name, value) in [
        ("origin", "https://other.dn7.cn"),
        ("origin", "https://app.dn7.cn.example.invalid"),
        ("origin", "http://app.dn7.cn"),
        ("origin", "null"),
        ("sec-fetch-site", "same-origin"),
        ("sec-fetch-site", "none"),
        ("sec-fetch-site", "cross-site"),
        ("host", "api.dn7.cn:443"),
        ("host", "app.dn7.cn"),
    ] {
        for req in [
            web("GET", "auth/me"),
            options("auth/login", "POST"),
            web("POST", "auth/login"),
        ] {
            let mut req = req.header("x-forwarded-host", HOST);
            req.headers_mut().unwrap().remove(name);
            denied(&empty(&app, req.header(name, value), 403).await);
        }
    }
    for name in ["origin", "host", "sec-fetch-site"] {
        let mut req = web("GET", "auth/me");
        req.headers_mut().unwrap().remove(name);
        denied(&empty(&app, req, 403).await);
        denied(&empty(&app, web("GET", "auth/me").header(name, "duplicate"), 400).await);
    }
    denied(
        &empty(
            &app,
            web("GET", "auth/me").uri("https://example.invalid/api/v1/auth/me"),
            403,
        )
        .await,
    );
}

#[tokio::test]
async fn existing_account_cookie_and_csrf_remain_required() {
    let data = Data::new();
    let email = "existing@example.invalid";
    let local = data.router();
    register(&local, email).await;
    denied(&empty(&local, options("auth/login", "POST"), 403).await);
    drop(local);
    let (app, _) = dn7_server::webapp_control_plane(&data.0, Default::default())
        .await
        .unwrap();
    let anon = empty(&app, web("GET", "auth/me"), 401).await;
    allowed(&anon);
    let login = json_req(&app, web("POST", "auth/login"), credentials(email), 200).await;
    allowed(&login);
    let browser = login.browser();
    let session = |method, path| web(method, path).header(header::COOKIE, &browser.cookie);
    let me = empty(&app, session("GET", "auth/me"), 200).await;
    assert_eq!(me.value, login.value);
    denied(&empty(&app, session("GET", "networks"), 404).await);
    for req in [
        session("POST", "devices"),
        session("POST", "devices").header("x-csrf-token", "invalid"),
    ] {
        let failure = json_req(&app, req, device(None), 403).await;
        allowed(&failure);
        failure.error("csrf_invalid");
    }
    let created = json_req(
        &app,
        session("POST", "devices").header("x-csrf-token", &browser.csrf),
        device(None),
        201,
    )
    .await;
    allowed(&created);
    assert_eq!(created.headers[header::ETAG], "\"1\"");
    assert_eq!(
        created.headers[header::ACCESS_CONTROL_EXPOSE_HEADERS],
        "ETag, Retry-After"
    );
    let logout = empty(
        &app,
        session("POST", "auth/logout").header("x-csrf-token", &browser.csrf),
        204,
    )
    .await;
    allowed(&logout);
    empty(&app, session("GET", "auth/me"), 401).await;
}
