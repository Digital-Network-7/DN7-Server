use super::*;
const BUCKET: &str = "server-backups";
const KEY: &str = "test-server/batch_1/part.bin";

#[test]
fn distinguish_missing_objects_transient_failures_and_protocol_errors() {
    for (code, error) in [
        (404, Error::NotFound),
        (401, Error::Authentication),
        (403, Error::Authentication),
        (408, Error::Transport),
        (429, Error::Transport),
        (500, Error::Transport),
        (502, Error::Transport),
        (503, Error::Transport),
        (504, Error::Transport),
        (204, Error::Remote),
        (301, Error::Remote),
        (307, Error::Remote),
        (400, Error::Remote),
        (412, Error::Remote),
    ] {
        assert_eq!(
            check_status(StatusCode::from_u16(code).unwrap(), StatusCode::OK),
            Err(error),
            "{code}"
        );
    }
}

fn initiation(name: &str) -> String {
    format!("<{name}><Bucket>{BUCKET}</Bucket><Key>{KEY}</Key><UploadId>one+/=</UploadId></{name}>")
}

#[test]
fn success_fields_in_an_error_or_a_different_document_never_prove_success() {
    let start = |body: &str| xml::initiated(body.as_bytes(), BUCKET, KEY);
    let valid = initiation("InitiateMultipartUploadResult");
    assert_eq!(start(&valid).as_deref(), Ok("one+/="));
    for invalid in [
        initiation("Error"),
        initiation("Other"),
        format!("{valid}<Error/>"),
        valid.replace(BUCKET, "other"),
        valid.replace(KEY, "different"),
        valid.replace("one+/=", ""),
        valid.replace("</UploadId>", "</UploadId><UploadId>second</UploadId>"),
    ] {
        assert_eq!(start(&invalid), Err(Error::Remote));
    }
}

use fixture::{reply, serve};
#[test]
fn signed_path_style_single_and_multipart_with_exact_ranges() {
    let start = initiation("InitiateMultipartUploadResult");
    let complete = format!(
        " \r\n<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<CompleteMultipartUploadResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Location>https://unused.invalid</Location><Bucket>{BUCKET}</Bucket><Key>{KEY}</Key><ETag>&quot;opaque-2&quot;</ETag></CompleteMultipartUploadResult>"
    );
    let (client, peer) = serve(vec![
        reply(200, "ETag: \"small\"\r\n", b""),
        reply(200, "", b"small"),
        reply(200, "", start.as_bytes()),
        reply(200, "ETag: \"part1\"\r\n", b""),
        reply(200, "ETag: \"part2\"\r\n", b""),
        reply(200, "", complete.as_bytes()),
        reply(
            206,
            "Content-Range: bytes 8388608-8388611/8388612\r\n",
            b"tail",
        ),
    ]);
    client.put(KEY, b"small").unwrap();
    assert_eq!(client.get_small(KEY, 5).unwrap(), b"small");
    let id = client.start(KEY).unwrap();
    let a = client.part(KEY, &id, 1, &vec![0x42; PART]).unwrap();
    let b = client.part(KEY, &id, 2, b"tail").unwrap();
    assert_eq!(a, "\"part1\"");
    assert_eq!(b, "\"part2\"");
    client.complete(KEY, &id, &[a, b]).unwrap();
    assert_eq!(
        client.range(KEY, PART as u64, 4, PART as u64 + 4).unwrap(),
        b"tail"
    );
    let received = peer.join().unwrap();
    assert_eq!(received.len(), 7);
    for (item, (method, suffix)) in received.iter().zip([
        ("PUT", ""),
        ("GET", ""),
        ("POST", "?uploads="),
        ("PUT", "?partNumber=1&uploadId=one%2B%2F%3D"),
        ("PUT", "?partNumber=2&uploadId=one%2B%2F%3D"),
        ("POST", "?uploadId=one%2B%2F%3D"),
        ("GET", ""),
    ]) {
        assert_eq!(item.method, method);
        assert_eq!(item.target, format!("/{BUCKET}/{KEY}{suffix}"));
    }
    assert_eq!(received[0].body, b"small");
    assert_eq!(received[3].body.len(), PART);
    assert_eq!(received[4].body, b"tail");
    assert_eq!(received[5].body,b"<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>&quot;part1&quot;</ETag></Part><Part><PartNumber>2</PartNumber><ETag>&quot;part2&quot;</ETag></Part></CompleteMultipartUpload>");
    assert_eq!(received[6].range.as_deref(), Some("bytes=8388608-8388611"));
}

#[test]
fn endpoint_must_be_an_unambiguous_https_origin() {
    for raw in [
        "http://store.invalid",
        "https://",
        "https://store.invalid/path",
        "https://store.invalid/..",
        "https://store.invalid/%2E",
        "https://@store.invalid",
        "https://a:b@store.invalid",
        "https://store.invalid?x=1",
        "https://store.invalid/#fragment",
        "https://store.invalid//",
        "https://store.invalid:0",
        "https://127.1",
        "https://0x7f000001",
        "https://store.invalid\\other",
        "https://store.invalid\t",
        "https://store..invalid",
    ] {
        assert!(matches!(
            Client::new(
                raw,
                "us-east-1",
                BUCKET,
                "sample".into(),
                uuid::Uuid::new_v4().to_string()
            ),
            Err(Error::Config)
        ));
    }
    for valid in [
        "https://store.invalid",
        "https://Store.invalid:443/",
        "https://127.0.0.1:8443",
        "https://[::1]:8443/",
    ] {
        assert!(origin(valid).is_ok());
    }
    assert!(matches!(
        wire::http(Http::builder(), rustls::RootCertStore::empty()),
        Err(Error::Config)
    ));
    for (region, bucket, access, secret) in [
        ("../bad", BUCKET, "x", "x"),
        ("us-east-1", "x/y", "x", "x"),
        ("us-east-1", "127.0.0.1", "x", "x"),
        ("us-east-1", BUCKET, "bad\r\n", "x"),
        ("us-east-1", BUCKET, "x", ""),
    ] {
        assert!(matches!(
            Client::build(
                "https://store.invalid",
                region,
                bucket,
                access.into(),
                secret.into(),
                || panic!("must reject before TLS")
            ),
            Err(Error::Config)
        ));
    }
}

#[test]
fn no_io_for_ambiguous_keys_invalid_ranges_or_excessive_metadata() {
    let (client, server) = serve(vec![]);
    for key in [
        "",
        "/",
        "a/",
        "/a",
        "a//b",
        "a/./b",
        "../b",
        "a/..",
        "b/../c",
        "a%2Fb",
        "a\\b",
        "a?b",
        "a#b",
        "a b",
        "a\nb",
        "中文",
        &"a".repeat(1025),
    ] {
        assert_eq!(client.get_small(key, 20), Err(Error::Config));
    }
    for (offset, count, total) in [
        (0, 0, 9),
        (0, 10, 9),
        (9, 1, 9),
        (u64::MAX, 1, 4),
        (0, 1, u64::MAX),
        (0, PART + 1, PART as u64 + 1),
    ] {
        assert_eq!(client.range(KEY, offset, count, total), Err(Error::Limit));
    }
    assert_eq!(client.get_small(KEY, usize::MAX), Err(Error::Limit));
    assert_eq!(client.put(KEY, &vec![0; SMALL + 1]), Err(Error::Limit));
    for n in [0, 10001, u16::MAX] {
        assert_eq!(client.part(KEY, "safe", n, b"one"), Err(Error::Limit));
    }
    for id in ["", "x y", "x\ny", &"a".repeat(1025)] {
        assert_eq!(client.part(KEY, id, 1, b"x"), Err(Error::Remote));
        assert_eq!(
            client.complete(KEY, id, &["\"one\"".into()]),
            Err(Error::Remote)
        );
    }
    assert_eq!(client.complete(KEY, "safe", &[]), Err(Error::Limit));
    assert_eq!(
        client.complete(KEY, "safe", &vec!["\"a\"".into(); PARTS + 1]),
        Err(Error::Limit)
    );
    for tag in [
        "",
        "unquoted",
        "\"\"",
        "W/\"weak\"",
        "\"missing",
        "\"embedded\"quote\"",
        "\"newline\n\"",
        &format!("\"{}\"", "x".repeat(255)),
    ] {
        assert_eq!(
            client.complete(KEY, "safe", &[tag.to_owned()]),
            Err(Error::Remote)
        );
    }
    assert!(server.join().unwrap().is_empty());
}

#[test]
fn rejects_an_unrelated_tls_name_before_any_http_bytes() {
    let (client, peer) = fixture::peer(vec![vec![]], false);
    assert_eq!(client.put(KEY, b"x"), Err(Error::Transport));
    assert!(peer.join().unwrap().is_empty());
}

#[test]
fn one_shot_redirects_denials_outages_and_missing_keys_do_not_replay() {
    let (client, peer) = serve(vec![
        reply(307, "Location: /other\r\n", b""),
        reply(503, "Retry-After: 1\r\n", b"untrusted remote text"),
        reply(404, "", b""),
        reply(403, "", b""),
        reply(200, "", b"small"),
    ]);
    assert_eq!(client.put(KEY, b"one"), Err(Error::Remote));
    assert_eq!(client.start(KEY), Err(Error::Transport));
    assert_eq!(client.get_small(KEY, 9), Err(Error::NotFound));
    assert_eq!(client.get_small(KEY, 9), Err(Error::Authentication));
    assert_eq!(client.get_small(KEY, 9).unwrap(), b"small");
    let received = peer.join().unwrap();
    assert_eq!(
        received
            .iter()
            .map(|x| x.method.as_str())
            .collect::<Vec<_>>(),
        ["PUT", "POST", "GET", "GET", "GET"]
    );
    assert!(received.iter().all(|r| !r.target.contains("other")));
}

#[test]
fn strict_ranges_require_the_requested_slice_and_full_object_length() {
    let (client,peer)=serve(vec![
        reply(200,"",b"full"),
        reply(206,"",b"cd"),
        reply(206,"Content-Range: bytes 0-1/6\r\n",b"cd"),
        reply(206,"Content-Range: bytes 2-3/9\r\n",b"cd"),
        reply(206,"Content-Range: bytes 2-3/6\r\n",b"c"),
        reply(206,"Content-Range: bytes 2-3/6\r\n",b"cde"),
        reply(206,"Content-Range: bytes 2-3/6\r\nContent-Range: bytes 2-3/6\r\n",b"cd"),
        reply(206,"Content-Range: bytes 2-3/6\r\nContent-Encoding: gzip\r\n",b"cd"),
        b"HTTP/1.1 206 Partial Content\r\nContent-Length: 2\r\nContent-Range: bytes 2-3/6\r\nConnection: close\r\n\r\nc".to_vec(),
        reply(206,"Content-Range: bytes 2-3/6\r\n",b"cd"),
        reply(200,"Content-Range: bytes 0-1/2\r\n",b"ab"),
        reply(200,"",b"too large"),
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n3\r\nabc\r\n3\r\ndef\r\n0\r\n\r\n".to_vec(),
    ]);
    for error in [
        Error::Remote,
        Error::Integrity,
        Error::Integrity,
        Error::Integrity,
        Error::Integrity,
        Error::Integrity,
        Error::Remote,
        Error::Remote,
        Error::Transport,
    ] {
        assert_eq!(client.range(KEY, 2, 2, 6), Err(error));
    }
    assert_eq!(client.range(KEY, 2, 2, 6).unwrap(), b"cd");
    assert_eq!(client.get_small(KEY, 2), Err(Error::Remote));
    assert_eq!(client.get_small(KEY, 3), Err(Error::Limit));
    assert_eq!(client.get_small(KEY, 5), Err(Error::Limit));
    assert_eq!(peer.join().unwrap().len(), 13);
}

#[test]
fn http_200_cannot_confirm_malformed_tags_or_failed_merge() {
    let tags = vec!["\"one\"".into()];
    let (client, peer) = serve(vec![
        reply(200, "", b""),
        reply(200, "ETag: weak\r\n", b""),
        reply(200, "ETag: \"a\"\r\nETag: \"b\"\r\n", b""),
        reply(
            200,
            "ETag: \"tag\"\r\n",
            b"<Error><Code>InvalidPart</Code></Error>",
        ),
        reply(200, "", b"  \n<Error><Code>InvalidPart</Code></Error>"),
        reply(
            200,
            "",
            b"\n<Error><Code>SlowDown</Code><Message>untrusted</Message></Error>",
        ),
        reply(200, "", &vec![b'x'; REPLY + 1]),
    ]);
    assert_eq!(client.put(KEY, b"x"), Err(Error::Remote));
    for _ in 0..3 {
        assert_eq!(client.part(KEY, "id", 1, b"x"), Err(Error::Remote));
    }
    assert_eq!(client.complete(KEY, "id", &tags), Err(Error::InvalidPart));
    assert_eq!(client.complete(KEY, "id", &tags), Err(Error::Transport));
    assert_eq!(client.start(KEY), Err(Error::Limit));
    assert_eq!(peer.join().unwrap().len(), 7);
}

#[test]
fn xml_only_accepts_a_single_success_for_the_expected_object() {
    let valid = format!(
        "<CompleteMultipartUploadResult><Bucket>{BUCKET}</Bucket><Key>{KEY}</Key><ETag>\"a&amp;b\"</ETag></CompleteMultipartUploadResult>"
    );
    assert_eq!(xml::completed(valid.as_bytes(), BUCKET, KEY, "id"), Ok(()));
    for invalid in [
        format!("{valid}{valid}"),
        format!("{valid}<Error/>"),
        format!("untrusted{valid}"),
        format!("<!DOCTYPE a>{valid}"),
        format!("<?xml version=\"1.0\" bogus=\"x\"?>{valid}"),
        format!("<?xml version=\"1.0\" encoding=\"UTF-8\" encoding=\"UTF-8\"?>{valid}"),
        format!("<?xml version=\"1.0\" standalone=\"wrong\"?>{valid}"),
        valid.replace(BUCKET, "another"),
        valid.replace(KEY, "another"),
        valid.replace(KEY, &format!(" {KEY} ")),
        valid.replace("ETag", "WrongTag"),
        valid.replace("a&amp;b", "<Error/>"),
        valid.replace("a&amp;b", "&bad;"),
        valid.replace("<Bucket>", "<Bucket xmlns=\"fake\">"),
        valid.replace("<ETag>", "<ETag>\"fake\"</ETag><ETag>"),
        valid.replace("<ETag>", "<Error/><ETag>"),
    ] {
        assert_eq!(
            xml::completed(invalid.as_bytes(), BUCKET, KEY, "id"),
            Err(Error::Remote)
        );
    }
    let encoded = xml::completion(&["\"a&</ETag>\"".into()]).unwrap();
    assert!(encoded.contains("&quot;a&amp;&lt;/ETag&gt;&quot;"));
}

#[test]
fn opaque_upload_id_is_one_canonical_signed_query_value() {
    let (client, peer) = serve(vec![reply(200, "ETag: \"x\"\r\n", b"")]);
    let id = "a~*%+/=&?x#";
    assert_eq!(client.part(KEY, id, 10000, b"z").unwrap(), "\"x\"");
    let sent = peer.join().unwrap();
    assert_eq!(
        sent[0].target,
        format!("/{BUCKET}/{KEY}?partNumber=10000&uploadId=a~%2A%25%2B%2F%3D%26%3Fx%23")
    );
}

#[test]
fn storage_reply_must_identify_expired_uploads_before_dropping_checkpoints() {
    let (client, peer) = serve(vec![
        reply(404, "", b"<html>NoSuchUpload</html>"),
        reply(404, "", b"<Error><Code>NoSuchBucket</Code></Error>"),
        reply(
            404,
            "",
            b"<Error><Code>NoSuchUpload</Code><UploadId>other</UploadId></Error>",
        ),
        reply(
            404,
            "",
            b"<Error><Code>NoSuchUpload</Code><UploadId>trial</UploadId></Error>",
        ),
        reply(200, "", b" \r\n<Error><Code>NoSuchUpload</Code></Error>"),
    ]);
    let response: Vec<_> = (0..4)
        .map(|_| client.part(KEY, "trial", 1, b"part").unwrap_err())
        .collect();
    let embedded = client
        .complete(KEY, "trial", &["\"first\"".into()])
        .unwrap_err();
    assert_eq!(peer.join().unwrap().len(), 5);
    assert_eq!(&response[..3], &[Error::Remote; 3]);
    assert_eq!(response[3], Error::UploadExpired);
    assert_eq!(response[3], embedded);
}
