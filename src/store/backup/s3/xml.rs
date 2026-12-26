//! Multipart responses can carry an error even after HTTP 200. Require one
//! document, the expected root and exact object identity before accepting it.
use super::{Error, PARTS, Result, etag, upload_id};
use quick_xml::{
    Reader,
    escape::{escape, unescape},
    events::{BytesStart, Event},
};
use std::{collections::BTreeMap, fmt::Write};

const START: &[u8] = b"InitiateMultipartUploadResult";
const FINISH: &[u8] = b"CompleteMultipartUploadResult";

pub(super) fn completion(tags: &[String]) -> Result<String> {
    if !(1..=PARTS).contains(&tags.len()) {
        return Err(Error::Limit);
    }
    let mut xml = String::from("<CompleteMultipartUpload>");
    for (i, tag) in tags.iter().enumerate() {
        let tag = escape(etag(tag)?);
        write!(
            &mut xml,
            "<Part><PartNumber>{}</PartNumber><ETag>{tag}</ETag></Part>",
            i + 1
        )
        .map_err(|_| Error::Limit)?;
    }
    xml.push_str("</CompleteMultipartUpload>");
    Ok(xml)
}

pub(super) fn initiated(raw: &[u8], bucket: &str, key: &str) -> Result<String> {
    let id = result(raw, START, bucket, key, None)?;
    if !upload_id(&id) {
        return Err(Error::Remote);
    }
    Ok(id)
}

pub(super) fn completed(raw: &[u8], bucket: &str, key: &str, upload: &str) -> Result<()> {
    let tag = result(raw, FINISH, bucket, key, Some(upload))?;
    etag(&tag).map(|_| ())
}

pub(super) fn failure(raw: &[u8], bucket: &str, key: &str, upload: Option<&str>) -> Error {
    result(raw, b"", bucket, key, upload)
        .err()
        .unwrap_or(Error::Remote)
}

fn result(
    raw: &[u8],
    expected: &[u8],
    bucket: &str,
    key: &str,
    upload: Option<&str>,
) -> Result<String> {
    let text = std::str::from_utf8(raw).map_err(|_| Error::Remote)?;
    let mut reader = Reader::from_str(text.trim_matches([' ', '\t', '\r', '\n']));
    reader.config_mut().trim_text(true);
    let mut event = reader.read_event().map_err(|_| Error::Remote)?;
    if let Event::Decl(decl) = event {
        if decl.version().map_err(|_| Error::Remote)?.as_ref() != b"1.0" {
            return Err(Error::Remote);
        }
        let raw = std::str::from_utf8(&decl).map_err(|_| Error::Remote)?;
        for (index, attr) in BytesStart::from_content(raw, 3).attributes().enumerate() {
            let attr = attr.map_err(|_| Error::Remote)?;
            match (index, attr.key.as_ref(), attr.value.as_ref()) {
                (0, b"version", b"1.0") | (1 | 2, b"standalone", b"yes" | b"no") => (),
                (1, b"encoding", encoding) if encoding.eq_ignore_ascii_case(b"UTF-8") => (),
                _ => return Err(Error::Remote),
            }
        }
        event = reader.read_event().map_err(|_| Error::Remote)?;
    }
    let Event::Start(root) = event else {
        return Err(Error::Remote);
    };
    let failed = root.name().as_ref() == b"Error";
    if !failed && root.name().as_ref() != expected {
        return Err(Error::Remote);
    }
    for attr in root.attributes() {
        let attr = attr.map_err(|_| Error::Remote)?;
        if attr.key.as_ref() != b"xmlns"
            || attr.value.as_ref() != b"http://s3.amazonaws.com/doc/2006-03-01/"
        {
            return Err(Error::Remote);
        }
    }
    let mut fields = BTreeMap::new();
    loop {
        match reader.read_event().map_err(|_| Error::Remote)? {
            Event::End(end) if end.name() == root.name() => break,
            Event::Start(tag) => {
                let name = tag.name();
                let field = std::str::from_utf8(name.as_ref()).map_err(|_| Error::Remote)?;
                let valid = if failed {
                    matches!(
                        field,
                        "Code"
                            | "Message"
                            | "Resource"
                            | "Key"
                            | "BucketName"
                            | "UploadId"
                            | "PartNumber"
                            | "ETag"
                            | "RequestId"
                            | "HostId"
                    )
                } else {
                    match field {
                        "Key" | "Bucket" => true,
                        "UploadId" => expected == START,
                        "Location" | "ETag" => expected == FINISH,
                        _ => false,
                    }
                };
                if !valid || tag.attributes().next().is_some() || fields.contains_key(field) {
                    return Err(Error::Remote);
                }
                let text = reader.read_text(name).map_err(|_| Error::Remote)?;
                let text = text.decode().map_err(|_| Error::Remote)?;
                if text.contains('<') || text.contains("]]>") {
                    return Err(Error::Remote);
                }
                let value = unescape(&text).map_err(|_| Error::Remote)?;
                if value.is_empty() || value.chars().any(char::is_control) {
                    return Err(Error::Remote);
                }
                fields.insert(field.to_owned(), value.into_owned());
            }
            _ => return Err(Error::Remote),
        }
    }
    if !matches!(reader.read_event(), Ok(Event::Eof)) {
        return Err(Error::Remote);
    }
    if failed {
        if fields.get("Key").is_some_and(|v| v != key)
            || fields.get("BucketName").is_some_and(|v| v != bucket)
            || fields
                .get("UploadId")
                .is_some_and(|v| Some(v.as_str()) != upload)
        {
            return Err(Error::Remote);
        }
        // Return only a retry category. Never surface the remote message.
        return Err(match fields.get("Code").map(String::as_str) {
            Some("NoSuchKey") if upload.is_none() && expected.is_empty() => Error::ObjectMissing,
            Some("InvalidPart") if upload.is_some() => Error::InvalidPart,
            Some("NoSuchUpload") if upload.is_some() => Error::UploadExpired,
            Some("SlowDown" | "RequestTimeout" | "ServiceUnavailable" | "InternalError") => {
                Error::Transport
            }
            Some("AccessDenied" | "SignatureDoesNotMatch" | "InvalidAccessKeyId") => {
                Error::Authentication
            }
            _ => Error::Remote,
        });
    }
    if fields.get("Bucket").map(String::as_str) != Some(bucket)
        || fields.get("Key").map(String::as_str) != Some(key)
    {
        return Err(Error::Remote);
    }
    fields
        .remove(if expected == START {
            "UploadId"
        } else {
            "ETag"
        })
        .ok_or(Error::Remote)
}
