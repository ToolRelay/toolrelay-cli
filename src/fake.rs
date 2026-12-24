//! A small local ToolRelay for tests: one HTTP answer per connection.

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use crate::env::Environment;

/// Serves `answer(request line and headers, body)`, a status and a JSON body,
/// as the API and the sign-in service of the environment it returns.
pub async fn serve(
    mut answer: impl FnMut(&str, &str) -> (u16, String) + Send + 'static,
) -> Environment {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        loop {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            let (head, body) = loop {
                assert_ne!(socket.read_buf(&mut request).await.unwrap(), 0);
                let text = String::from_utf8_lossy(&request);
                let Some((head, body)) = text.split_once("\r\n\r\n") else {
                    continue;
                };
                let length = head
                    .to_ascii_lowercase()
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length:")?.trim().parse().ok())
                    .unwrap_or(0);
                if body.len() >= length {
                    break (head.to_owned(), body.to_owned());
                }
            };
            let (status, reply) = answer(&head, &body);
            let reply = format!(
                "HTTP/1.1 {status} \r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
                reply.len()
            );
            socket.write_all(reply.as_bytes()).await.unwrap();
        }
    });
    let origin: &'static str = origin.leak();
    Environment {
        name: "preview",
        origin,
        auth: origin,
        client_id: "cli",
    }
}
