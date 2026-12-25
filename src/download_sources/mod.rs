pub mod google_play;
pub mod fdroid;
pub mod apkpure;

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::time::Duration;

    use sha2::{Digest, Sha256};
    use tokio_dl_stream_to_disk::AsyncDownload;

    /// Answers one request after the other with one of `bodies` each, and gives the URL. Each
    /// answer promises `length` bytes.
    fn serve(bodies: Vec<Vec<u8>>, length: usize) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/file", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            for body in bodies {
                let (mut connection, _) = listener.accept().unwrap();
                connection.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
                let mut request = Vec::new();
                let mut byte = [0];
                while !request.ends_with(b"\r\n\r\n") {
                    connection.read_exact(&mut byte).unwrap();
                    request.push(byte[0]);
                }
                write!(connection, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", length).unwrap();
                connection.write_all(&body).unwrap();
            }
        });
        url
    }

    /// The last write goes on in the background, so without a flush only some downloads are
    /// short. Enough of them make the test fail every time.
    #[tokio::test]
    async fn a_file_is_complete_when_its_download_returns() {
        const COUNT: usize = 100;
        let body: Vec<u8> = (0..3_000_u32).map(|i| (i % 251) as u8).collect();
        let url = serve(vec![body.clone(); 2 * COUNT], body.len());
        let dir = tempfile::tempdir().unwrap();
        let mut incomplete = 0;
        for i in 0..COUNT {
            let plain = format!("{}.plain", i);
            AsyncDownload::new(&url, dir.path(), &plain).download(&None).await.unwrap();
            incomplete += usize::from(std::fs::read(dir.path().join(plain)).unwrap() != body);

            let hashed = format!("{}.hashed", i);
            let hash = AsyncDownload::new(&url, dir.path(), &hashed).get().await.unwrap().download_and_return_sha256sum(&None).await.unwrap();
            assert_eq!(hash, Sha256::digest(&body).to_vec());
            incomplete += usize::from(std::fs::read(dir.path().join(hashed)).unwrap() != body);
        }
        assert_eq!(incomplete, 0, "of {} files", 2 * COUNT);
    }

    #[tokio::test]
    async fn an_interrupted_download_leaves_no_file_and_can_be_repeated() {
        let body = vec![7; 300_000];
        let url = serve(vec![body[..200_000].to_vec(), body.clone()], body.len());
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("file");

        assert!(AsyncDownload::new(&url, dir.path(), "file").download_and_return_sha256sum(&None).await.is_err());
        assert!(!file.exists());

        let hash = AsyncDownload::new(&url, dir.path(), "file").download_and_return_sha256sum(&None).await.unwrap();
        assert_eq!(hash, Sha256::digest(&body).to_vec());
        assert_eq!(std::fs::read(file).unwrap(), body);
    }

    #[tokio::test]
    async fn a_download_does_not_replace_a_file() {
        let url = serve(vec![b"new".to_vec()], 3);
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("file");
        std::fs::write(&file, "old").unwrap();

        assert!(AsyncDownload::new(&url, dir.path(), "file").download(&None).await.is_err());
        assert_eq!(std::fs::read(file).unwrap(), b"old");
    }
}
