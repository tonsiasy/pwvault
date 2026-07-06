use std::sync::Arc;

use askama::Template;
use axum::extract::State;
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::Form;
use axum_extra::extract::cookie::{Cookie, CookieJar, SameSite};
use serde::Deserialize;

use crate::web::{dispatch, WebState};
use pwvault_protocol::Request;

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

// TEMPORARY stub so Task 4's router compiles; replaced with the real list page in Task 5.
pub async fn list_page() -> axum::response::Html<String> {
    axum::response::Html("<main>ok</main>".into())
}
