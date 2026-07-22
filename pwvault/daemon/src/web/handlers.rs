use std::sync::Arc;

use askama::Template;
use axum::extract::State;
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::Form;
use axum_extra::extract::cookie::{Cookie, CookieJar, SameSite};
use serde::Deserialize;

use crate::web::{dispatch, WebState};
use pwvault_protocol::{Request, ResponseData};

pub const COOKIE: &str = "pw_session";

#[derive(Template)]
#[template(path = "login.html")]
struct LoginTemplate {
    error: Option<String>,
}

fn render<T: Template>(t: T) -> Html<String> {
    Html(
        t.render()
            .unwrap_or_else(|e| format!("template error: {e}")),
    )
}

pub async fn login_page() -> Html<String> {
    render(LoginTemplate { error: None })
}

#[derive(Deserialize)]
pub struct LoginForm {
    user: String,
    password: String,
}

pub async fn login_submit(
    State(state): State<WebState>,
    jar: CookieJar,
    Form(form): Form<LoginForm>,
) -> Response {
    let resp = dispatch(
        &state.app,
        Request::Unlock {
            user: form.user.clone(),
            password: form.password,
        },
    )
    .await;
    if resp.ok {
        let (token, _csrf) = state.web.create(&form.user);
        let cookie = Cookie::build((COOKIE, token))
            .http_only(true)
            .same_site(SameSite::Strict)
            .path("/")
            .build();
        (jar.add(cookie), Redirect::to("/")).into_response()
    } else {
        render(LoginTemplate {
            error: Some("invalid master password".into()),
        })
        .into_response()
    }
}

// Re-export so mod.rs can reference the WebState type param cleanly.
pub type _AppArc = Arc<crate::dispatch::AppState>;

use axum::extract::Query;
use axum::Extension;

use crate::web::auth::CurrentUser;

pub struct EntryRow {
    pub name: String,
    pub category: String,
    pub label: String,
    pub initial: String,
}

/// Human-facing category label: "credit_card" → "credit card".
fn category_label(category: &str) -> String {
    category.replace('_', " ")
}

/// Uppercased first character of a name, for the monogram tile.
fn initial_of(name: &str) -> String {
    name.chars()
        .next()
        .map(|c| c.to_uppercase().to_string())
        .unwrap_or_else(|| "•".to_string())
}

fn json_str(entry: &serde_json::Value, key: &str) -> Option<String> {
    entry.get(key).and_then(|v| v.as_str()).map(str::to_string)
}

#[derive(Template)]
#[template(path = "list.html")]
struct ListTemplate {
    user: String,
    csrf: String,
    entries: Vec<EntryRow>,
}

#[derive(Template)]
#[template(path = "_rows.html")]
struct RowsTemplate {
    entries: Vec<EntryRow>,
    csrf: String,
}

/// Fetch entries for a user via dispatch(List) and map to rows, optionally filtered.
async fn rows_for(state: &WebState, user: &str, filter: Option<&str>) -> Vec<EntryRow> {
    let resp = dispatch(
        &state.app,
        Request::List {
            user: user.to_string(),
        },
    )
    .await;
    let names = match resp.data {
        Some(ResponseData::Names { names }) => names,
        _ => Vec::new(),
    };
    let names: Vec<String> = names
        .into_iter()
        .filter(|n| {
            filter
                .map(|f| n.to_lowercase().contains(&f.to_lowercase()))
                .unwrap_or(true)
        })
        .collect();
    // One in-process Get per row to surface the category on the list page.
    let mut rows = Vec::with_capacity(names.len());
    for name in names {
        let resp = dispatch(
            &state.app,
            Request::Get {
                user: user.to_string(),
                name: name.clone(),
                field: None,
                totp: false,
            },
        )
        .await;
        let category = match resp.data {
            Some(ResponseData::Entry { entry }) => {
                json_str(&entry, "category").unwrap_or_else(|| "other".to_string())
            }
            _ => "other".to_string(),
        };
        rows.push(EntryRow {
            label: category_label(&category),
            initial: initial_of(&name),
            name,
            category,
        });
    }
    rows
}

pub async fn list_page(
    State(state): State<WebState>,
    Extension(cur): Extension<CurrentUser>,
) -> Html<String> {
    let entries = rows_for(&state, &cur.user, None).await;
    render(ListTemplate {
        user: cur.user,
        csrf: cur.csrf,
        entries,
    })
}

#[derive(Deserialize)]
pub struct SearchQuery {
    q: String,
}

pub async fn search(
    State(state): State<WebState>,
    Extension(cur): Extension<CurrentUser>,
    Query(query): Query<SearchQuery>,
) -> Html<String> {
    let entries = rows_for(&state, &cur.user, Some(&query.q)).await;
    render(RowsTemplate {
        entries,
        csrf: cur.csrf,
    })
}

use axum::extract::Path;
use axum::http::StatusCode;

#[derive(Template)]
#[template(path = "entry.html")]
struct EntryTemplate {
    user: String,
    csrf: String,
    name: String,
    category: String,
    label: String,
    initial: String,
    url: Option<String>,
    notes: Option<String>,
    has_username: bool,
    has_password: bool,
    has_totp: bool,
}

fn json_has(entry: &serde_json::Value, key: &str) -> bool {
    entry.get(key).map(|v| !v.is_null()).unwrap_or(false)
}

pub async fn entry_page(
    State(state): State<WebState>,
    Extension(cur): Extension<CurrentUser>,
    Path(name): Path<String>,
) -> Response {
    let resp = dispatch(
        &state.app,
        Request::Get {
            user: cur.user.clone(),
            name: name.clone(),
            field: None,
            totp: false,
        },
    )
    .await;
    match resp.data {
        Some(ResponseData::Entry { entry }) => {
            let category = json_str(&entry, "category").unwrap_or_else(|| "other".to_string());
            render(EntryTemplate {
                user: cur.user,
                csrf: cur.csrf,
                label: category_label(&category),
                initial: initial_of(&name),
                category,
                url: json_str(&entry, "url"),
                notes: json_str(&entry, "notes"),
                name,
                has_username: json_has(&entry, "username"),
                has_password: json_has(&entry, "password"),
                has_totp: json_has(&entry, "totp_secret"),
            })
            .into_response()
        }
        _ => (StatusCode::NOT_FOUND, "entry not found").into_response(),
    }
}

/// GET /entry/:name/field/:field — return one raw field value as text/plain.
/// Secrets are fetched on demand (reveal/copy), never pre-rendered into the page.
pub async fn field_value(
    State(state): State<WebState>,
    Extension(cur): Extension<CurrentUser>,
    Path((name, field)): Path<(String, String)>,
) -> Response {
    let resp = dispatch(
        &state.app,
        Request::Get {
            user: cur.user,
            name,
            field: Some(field),
            totp: false,
        },
    )
    .await;
    match resp.data {
        Some(ResponseData::Value { value }) => value.into_response(),
        _ => (StatusCode::NOT_FOUND, "no field").into_response(),
    }
}

pub async fn entry_totp(
    State(state): State<WebState>,
    Extension(cur): Extension<CurrentUser>,
    Path(name): Path<String>,
) -> Response {
    let resp = dispatch(
        &state.app,
        Request::Get {
            user: cur.user,
            name,
            field: None,
            totp: true,
        },
    )
    .await;
    match resp.data {
        // Plain text: the caller sets it via textContent (inert). Server-generated
        // digits only, but keeping it text avoids any HTML-swap on a user-reachable path.
        Some(ResponseData::Value { value }) => {
            let seconds = 30 - (now_unix() % 30);
            format!("{value} ({seconds}s)").into_response()
        }
        _ => (StatusCode::BAD_REQUEST, "no TOTP").into_response(),
    }
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

use pwvault_protocol::NewEntry;

#[derive(Template)]
#[template(path = "new.html")]
struct NewTemplate {
    user: String,
    csrf: String,
}

pub async fn new_page(Extension(cur): Extension<CurrentUser>) -> Html<String> {
    render(NewTemplate {
        user: cur.user,
        csrf: cur.csrf,
    })
}

#[derive(Deserialize)]
pub struct NewForm {
    csrf: String,
    name: String,
    category: String,
    username: String,
    password: String,
    totp_secret: String,
    url: String,
    notes: String,
}

fn opt(s: String) -> Option<String> {
    if s.trim().is_empty() {
        None
    } else {
        Some(s)
    }
}

pub async fn new_submit(
    State(state): State<WebState>,
    Extension(cur): Extension<CurrentUser>,
    Form(form): Form<NewForm>,
) -> Response {
    if !crate::web::auth::csrf_ok(&cur.csrf, Some(&form.csrf)) {
        return (StatusCode::FORBIDDEN, "bad csrf").into_response();
    }
    let entry = NewEntry {
        name: form.name,
        category: form.category,
        username: opt(form.username),
        password: opt(form.password),
        totp_secret: opt(form.totp_secret),
        url: opt(form.url),
        notes: opt(form.notes),
    };
    let resp = dispatch(
        &state.app,
        Request::Add {
            user: cur.user,
            entry,
        },
    )
    .await;
    if resp.ok {
        Redirect::to("/").into_response()
    } else {
        let msg = resp
            .error
            .map(|e| e.message)
            .unwrap_or_else(|| "error".into());
        (StatusCode::BAD_REQUEST, msg).into_response()
    }
}

#[derive(Template)]
#[template(path = "_generated.html")]
struct GeneratedTemplate {
    password: String,
}

#[derive(Deserialize)]
pub struct GenQuery {
    length: Option<usize>,
    symbols: Option<bool>,
}

pub async fn generate(Query(q): Query<GenQuery>) -> Html<String> {
    // Clamp to a sane range: a huge `length` on this shared daemon would otherwise
    // be an allocation/CPU DoS reachable by any authenticated session.
    let length = q.length.unwrap_or(24).clamp(4, 128);
    let opts = pwvault_core::password::GenOptions {
        length,
        upper: true,
        digits: true,
        symbols: q.symbols.unwrap_or(true),
    };
    render(GeneratedTemplate {
        password: pwvault_core::password::generate(&opts),
    })
}

#[derive(Deserialize)]
pub struct CsrfForm {
    csrf: String,
}

pub async fn delete_entry(
    State(state): State<WebState>,
    Extension(cur): Extension<CurrentUser>,
    Path(name): Path<String>,
    Form(form): Form<CsrfForm>,
) -> Response {
    if !crate::web::auth::csrf_ok(&cur.csrf, Some(&form.csrf)) {
        return (StatusCode::FORBIDDEN, "bad csrf").into_response();
    }
    dispatch(
        &state.app,
        Request::Remove {
            user: cur.user,
            name,
        },
    )
    .await;
    Redirect::to("/").into_response()
}

pub async fn logout(
    State(state): State<WebState>,
    Extension(cur): Extension<CurrentUser>,
    jar: CookieJar,
    Form(form): Form<CsrfForm>,
) -> Response {
    if !crate::web::auth::csrf_ok(&cur.csrf, Some(&form.csrf)) {
        return (StatusCode::FORBIDDEN, "bad csrf").into_response();
    }
    dispatch(
        &state.app,
        Request::Lock {
            user: Some(cur.user),
        },
    )
    .await;
    if let Some(c) = jar.get(COOKIE) {
        state.web.remove(c.value());
    }
    let jar = jar.remove(Cookie::from(COOKIE));
    (jar, Redirect::to("/login")).into_response()
}
