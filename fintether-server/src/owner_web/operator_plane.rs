//! Operator listener. No owner cookie, session, or CSRF check.
use super::{response, BODY_LIMIT};
use crate::operator_hooks::{
    OperatorPlaneHandler, OperatorPlaneRequest, OwnerRouteReply, OWNER_ROUTE_REPLY_LIMIT,
};
use http_body_util::{BodyExt, Limited};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::Semaphore;

pub(super) async fn serve_connection<T: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    stream: T,
    handler: Arc<dyn OperatorPlaneHandler>,
    jobs: Arc<Semaphore>,
    peer: SocketAddr,
) {
    let service = service_fn(move |req: Request<Incoming>| {
        let handler = handler.clone();
        let jobs = jobs.clone();
        async move {
            let result = handle(req, handler, jobs, peer).await;
            let mut response = result.unwrap_or_else(|status| response(status, "", "text/plain"));
            response
                .headers_mut()
                .insert("connection", "close".parse().unwrap());
            Ok::<_, Infallible>(super::transport::pack(response))
        }
    });
    let connection = hyper::server::conn::http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(Duration::from_secs(5))
        .max_headers(32)
        .max_buf_size(8192)
        .keep_alive(false)
        .serve_connection(TokioIo::new(stream), service);
    let _ = tokio::time::timeout(super::transport::CONNECTION_DEADLINE, connection).await;
}

async fn handle(
    req: Request<Incoming>,
    handler: Arc<dyn OperatorPlaneHandler>,
    jobs: Arc<Semaphore>,
    peer: SocketAddr,
) -> Result<Response<String>, StatusCode> {
    if req.headers().contains_key("cookie") {
        return Err(StatusCode::UNAUTHORIZED);
    }
    if req.uri().query().is_some() {
        return Err(StatusCode::BAD_REQUEST);
    }
    let method = req.method().clone();
    if method != hyper::Method::GET && method != hyper::Method::POST {
        return Err(StatusCode::METHOD_NOT_ALLOWED);
    }
    let path = req.uri().path().to_owned();
    if !super::routes::mount_path_is_safe(&path) {
        return Err(StatusCode::NOT_FOUND);
    }
    let authorization = single_header(&req, "authorization")?;
    if method == hyper::Method::POST
        && single_header(&req, "content-type")? != Some("application/json".to_owned())
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let body = collect(req).await?;
    let permit = jobs
        .try_acquire_owned()
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let handler_for_task = handler.clone();
    let method_name = method.as_str().to_owned();
    let path_for_task = path.clone();
    let body_for_task = body.clone();
    let authorization_for_task = authorization.clone();
    let task = tokio::spawn(async move {
        let _permit = permit;
        handler_for_task
            .handle(OperatorPlaneRequest {
                method: &method_name,
                path: &path_for_task,
                body: &body_for_task,
                authorization: authorization_for_task.as_deref(),
                peer,
            })
            .await
    });
    match tokio::time::timeout(crate::operator_hooks::HOOK_TIMEOUT, task).await {
        Ok(Ok(Ok(Some(reply)))) => reply_response(reply),
        Ok(Ok(Ok(None))) => Err(StatusCode::NOT_FOUND),
        Ok(Ok(Err(_))) | Ok(Err(_)) | Err(_) => Err(StatusCode::INTERNAL_SERVER_ERROR),
    }
}

fn reply_response(reply: OwnerRouteReply) -> Result<Response<String>, StatusCode> {
    if reply.body.len() > OWNER_ROUTE_REPLY_LIMIT
        || serde_json::from_str::<serde_json::Value>(&reply.body).is_err()
    {
        return Err(StatusCode::INTERNAL_SERVER_ERROR);
    }
    let status =
        StatusCode::from_u16(reply.status.as_u16()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    Ok(response(status, &reply.body, "application/json"))
}

async fn collect(req: Request<Incoming>) -> Result<String, StatusCode> {
    let bytes = Limited::new(req.into_body(), BODY_LIMIT)
        .collect()
        .await
        .map_err(|_| StatusCode::PAYLOAD_TOO_LARGE)?
        .to_bytes();
    String::from_utf8(bytes.to_vec()).map_err(|_| StatusCode::BAD_REQUEST)
}

fn single_header(req: &Request<Incoming>, name: &str) -> Result<Option<String>, StatusCode> {
    let mut values = req.headers().get_all(name).iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(StatusCode::BAD_REQUEST);
    }
    value
        .to_str()
        .map(|text| Some(text.to_owned()))
        .map_err(|_| StatusCode::BAD_REQUEST)
}
