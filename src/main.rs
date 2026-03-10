use std::env;
use std::fmt::Write as FmtWrite;
use std::io::Write as IoWrite;

use ecdsa::signature::Signer;
use p256::ecdsa::{DerSignature, SigningKey};
use sec1::DecodeEcPrivateKey;
use reqwest::header::{CONTENT_TYPE, HeaderValue};
use sha2::{Digest, Sha256};

// ---------------------------------------------------------------------------
// Fixed-capacity buffer – every runtime allocation goes through here.
// ---------------------------------------------------------------------------
const BUF_CAP: usize = 65536; // 64 KiB

struct FixedBuf {
    data: [u8; BUF_CAP],
    len: usize,
}

impl FixedBuf {
    const fn new() -> Self {
        Self {
            data: [0u8; BUF_CAP],
            len: 0,
        }
    }

    fn clear(&mut self) {
        self.len = 0;
    }

    fn as_str(&self) -> &str {
        unsafe { std::str::from_utf8_unchecked(&self.data[..self.len]) }
    }

    fn push_str(&mut self, s: &str) {
        let bytes = s.as_bytes();
        assert!(
            self.len + bytes.len() <= BUF_CAP,
            "FixedBuf overflow ({} + {} > {})",
            self.len,
            bytes.len(),
            BUF_CAP
        );
        self.data[self.len..self.len + bytes.len()].copy_from_slice(bytes);
        self.len += bytes.len();
    }

    fn push_bytes(&mut self, bytes: &[u8]) {
        assert!(
            self.len + bytes.len() <= BUF_CAP,
            "FixedBuf overflow ({} + {} > {})",
            self.len,
            bytes.len(),
            BUF_CAP
        );
        self.data[self.len..self.len + bytes.len()].copy_from_slice(bytes);
        self.len += bytes.len();
    }

    fn remaining_mut(&mut self) -> &mut [u8] {
        &mut self.data[self.len..]
    }

    fn advance(&mut self, n: usize) {
        self.len += n;
        assert!(self.len <= BUF_CAP);
    }
}

impl FmtWrite for FixedBuf {
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        if self.len + s.len() > BUF_CAP {
            return Err(std::fmt::Error);
        }
        self.push_str(s);
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Base64-URL encoding (no padding) – written by hand, no library.
// ---------------------------------------------------------------------------
const B64URL_CHARS: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Encode `input` into the `out` buffer, returning the number of bytes written.
fn base64url_encode_to(input: &[u8], out: &mut [u8]) -> usize {
    let mut o = 0;
    let chunks = input.len() / 3;
    for i in 0..chunks {
        let b0 = input[i * 3] as usize;
        let b1 = input[i * 3 + 1] as usize;
        let b2 = input[i * 3 + 2] as usize;
        out[o] = B64URL_CHARS[b0 >> 2];
        out[o + 1] = B64URL_CHARS[((b0 & 0x03) << 4) | (b1 >> 4)];
        out[o + 2] = B64URL_CHARS[((b1 & 0x0f) << 2) | (b2 >> 6)];
        out[o + 3] = B64URL_CHARS[b2 & 0x3f];
        o += 4;
    }
    let rem = input.len() % 3;
    if rem == 1 {
        let b0 = input[chunks * 3] as usize;
        out[o] = B64URL_CHARS[b0 >> 2];
        out[o + 1] = B64URL_CHARS[(b0 & 0x03) << 4];
        o += 2;
    } else if rem == 2 {
        let b0 = input[chunks * 3] as usize;
        let b1 = input[chunks * 3 + 1] as usize;
        out[o] = B64URL_CHARS[b0 >> 2];
        out[o + 1] = B64URL_CHARS[((b0 & 0x03) << 4) | (b1 >> 4)];
        out[o + 2] = B64URL_CHARS[(b1 & 0x0f) << 2];
        o += 3;
    }
    o
}

/// Encode into a FixedBuf, appending to current contents.
fn base64url_encode_append(input: &[u8], buf: &mut FixedBuf) {
    let n = base64url_encode_to(input, buf.remaining_mut());
    buf.advance(n);
}

/// Encode into a fresh region of `scratch`, returning the str slice.
fn base64url_encode_str<'a>(input: &[u8], scratch: &'a mut [u8]) -> &'a str {
    let n = base64url_encode_to(input, scratch);
    unsafe { std::str::from_utf8_unchecked(&scratch[..n]) }
}

// ---------------------------------------------------------------------------
// Minimal JSON property extraction – no allocating JSON parser.
// ---------------------------------------------------------------------------

/// Find the string value for a given key in a flat JSON object.
/// Returns the unescaped value (assumes no escaped quotes in values).
fn json_find_string<'a>(json: &'a str, key: &str) -> Option<&'a str> {
    // Look for "key":"value" or "key" : "value"
    let needle_quoted = {
        // Build "\"key\"" to search for
        let mut buf = [0u8; 256];
        let mut n = 0;
        buf[n] = b'"';
        n += 1;
        for &b in key.as_bytes() {
            buf[n] = b;
            n += 1;
        }
        buf[n] = b'"';
        n += 1;
        unsafe { std::str::from_utf8_unchecked(&buf[..n]).to_owned() }
    };

    let mut search_from = 0;
    loop {
        let pos = json[search_from..].find(&needle_quoted)?;
        let abs_pos = search_from + pos;
        // Move past the key and its closing quote
        let after_key = abs_pos + needle_quoted.len();
        // Skip whitespace and colon
        let rest = json[after_key..].trim_start();
        if !rest.starts_with(':') {
            search_from = after_key;
            continue;
        }
        let rest = rest[1..].trim_start();
        if !rest.starts_with('"') {
            return None;
        }
        let val_start = (json.len() - rest.len()) + 1;
        let val_end = json[val_start..].find('"')?;
        return Some(&json[val_start..val_start + val_end]);
    }
}

/// Find a JSON array value for a given key, returning the inner contents (between [ and ]).
fn json_find_array<'a>(json: &'a str, key: &str) -> Option<&'a str> {
    let needle_quoted = {
        let mut buf = [0u8; 256];
        let mut n = 0;
        buf[n] = b'"';
        n += 1;
        for &b in key.as_bytes() {
            buf[n] = b;
            n += 1;
        }
        buf[n] = b'"';
        n += 1;
        unsafe { std::str::from_utf8_unchecked(&buf[..n]).to_owned() }
    };

    let pos = json.find(&needle_quoted)?;
    let after_key = pos + needle_quoted.len();
    let rest = json[after_key..].trim_start();
    if !rest.starts_with(':') {
        return None;
    }
    let rest = rest[1..].trim_start();
    if !rest.starts_with('[') {
        return None;
    }
    let arr_start = json.len() - rest.len() + 1; // skip '['
    let arr_end_rel = rest[1..].find(']')?;
    Some(&json[arr_start..arr_start + arr_end_rel])
}

/// Extract all quoted strings from a JSON array fragment.
fn json_array_strings<'a>(array_inner: &'a str) -> impl Iterator<Item = &'a str> {
    let mut rest = array_inner;
    std::iter::from_fn(move || {
        let start = rest.find('"')? + 1;
        rest = &rest[start..];
        let end = rest.find('"')?;
        let val = &rest[..end];
        rest = &rest[end + 1..];
        Some(val)
    })
}

/// Iterate JSON objects in a JSON array string (the stuff between []).
/// Yields substrings for each {...} object.
fn json_array_objects<'a>(array_inner: &'a str) -> impl Iterator<Item = &'a str> {
    let mut rest = array_inner;
    std::iter::from_fn(move || {
        let start = rest.find('{')? ;
        // Find matching closing brace (assuming no nested braces in values)
        let mut depth = 0i32;
        let bytes = rest[start..].as_bytes();
        let mut end = 0;
        for (i, &b) in bytes.iter().enumerate() {
            if b == b'{' {
                depth += 1;
            } else if b == b'}' {
                depth -= 1;
                if depth == 0 {
                    end = start + i + 1;
                    break;
                }
            }
        }
        if end == 0 {
            return None;
        }
        let obj = &rest[start..end];
        rest = &rest[end..];
        Some(obj)
    })
}

// ---------------------------------------------------------------------------
// ACME directory
// ---------------------------------------------------------------------------
struct AcmeDirectory {
    new_account: String,
    new_order: String,
    new_nonce: String,
}

// ---------------------------------------------------------------------------
// Statics for pinned buffers (single-threaded via tokio current_thread)
// ---------------------------------------------------------------------------
static mut BUF_SCRATCH: FixedBuf = FixedBuf::new();
static mut BUF_RESPONSE: FixedBuf = FixedBuf::new();
static mut BUF_PAYLOAD: FixedBuf = FixedBuf::new();
static mut BUF_B64: FixedBuf = FixedBuf::new();

/// Get a mutable reference to a scratch buffer.
/// SAFETY: only safe in single-threaded context.
macro_rules! sbuf {
    (scratch) => {
        unsafe { &mut *std::ptr::addr_of_mut!(BUF_SCRATCH) }
    };
    (response) => {
        unsafe { &mut *std::ptr::addr_of_mut!(BUF_RESPONSE) }
    };
    (payload) => {
        unsafe { &mut *std::ptr::addr_of_mut!(BUF_PAYLOAD) }
    };
    (b64) => {
        unsafe { &mut *std::ptr::addr_of_mut!(BUF_B64) }
    };
}

// ---------------------------------------------------------------------------
// HTTP helpers
// ---------------------------------------------------------------------------
async fn http_get_string(client: &reqwest::Client, url: &str, buf: &mut FixedBuf) -> Result<(), String> {
    buf.clear();
    let resp = client.get(url).send().await.map_err(|e| format!("GET {url}: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("GET {url}: status {}", resp.status()));
    }
    let bytes = resp.bytes().await.map_err(|e| format!("GET {url} body: {e}"))?;
    buf.push_bytes(&bytes);
    Ok(())
}

async fn http_head_nonce(client: &reqwest::Client, url: &str) -> Result<String, String> {
    let resp = client.head(url).send().await.map_err(|e| format!("HEAD {url}: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("HEAD {url}: status {}", resp.status()));
    }
    let nonce = resp
        .headers()
        .get("Replay-Nonce")
        .ok_or("No Replay-Nonce header")?
        .to_str()
        .map_err(|e| format!("Replay-Nonce not UTF-8: {e}"))?;
    Ok(nonce.to_owned())
}

/// POST with application/jose+json, returns (body, Location header).
async fn http_post_jose(
    client: &reqwest::Client,
    url: &str,
    payload: &str,
    resp_buf: &mut FixedBuf,
) -> Result<String, String> {
    resp_buf.clear();
    let resp = client
        .post(url)
        .header(CONTENT_TYPE, HeaderValue::from_static("application/jose+json"))
        .body(payload.to_owned())
        .send()
        .await
        .map_err(|e| format!("POST {url}: {e}"))?;

    let location = resp
        .headers()
        .get("Location")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();

    let bytes = resp.bytes().await.map_err(|e| format!("POST {url} body: {e}"))?;
    resp_buf.push_bytes(&bytes);
    Ok(location)
}

async fn http_patch_json(
    client: &reqwest::Client,
    url: &str,
    api_key: &str,
    body: &str,
) -> Result<(), String> {
    let resp = client
        .patch(url)
        .header(CONTENT_TYPE, HeaderValue::from_static("application/json"))
        .header("Authorization", format!("Bearer {api_key}"))
        .body(body.to_owned())
        .send()
        .await
        .map_err(|e| format!("PATCH {url}: {e}"))?;
    if !resp.status().is_success() {
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        return Err(format!("PATCH {url}: status {status}: {text}"));
    }
    Ok(())
}

async fn http_get_with_auth(
    client: &reqwest::Client,
    url: &str,
    api_key: &str,
    buf: &mut FixedBuf,
) -> Result<(), String> {
    buf.clear();
    let resp = client
        .get(url)
        .header("Authorization", format!("Bearer {api_key}"))
        .send()
        .await
        .map_err(|e| format!("GET {url}: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("GET {url}: status {}", resp.status()));
    }
    let bytes = resp.bytes().await.map_err(|e| format!("GET {url} body: {e}"))?;
    buf.push_bytes(&bytes);
    Ok(())
}

// ---------------------------------------------------------------------------
// ECDSA / JWS helpers
// ---------------------------------------------------------------------------

fn signing_key_from_base64(b64: &str) -> Result<SigningKey, String> {
    // Standard base64 decode by hand
    let raw = base64_standard_decode(b64)?;
    // C# ImportECPrivateKey uses SEC1/RFC 5915 DER format
    SigningKey::from_sec1_der(&raw).map_err(|e| format!("Failed to parse EC private key: {e}"))
}

fn base64_standard_decode(input: &str) -> Result<Vec<u8>, String> {
    // Minimal standard base64 decoder (with +/ and optional = padding)
    const DECODE: [u8; 128] = {
        let mut t = [0xFFu8; 128];
        let mut i = 0u8;
        while i < 26 {
            t[(b'A' + i) as usize] = i;
            i += 1;
        }
        i = 0;
        while i < 26 {
            t[(b'a' + i) as usize] = 26 + i;
            i += 1;
        }
        i = 0;
        while i < 10 {
            t[(b'0' + i) as usize] = 52 + i;
            i += 1;
        }
        t[b'+' as usize] = 62;
        t[b'/' as usize] = 63;
        t
    };

    let input = input.trim_end_matches('=');
    let bytes = input.as_bytes();
    let out_len = bytes.len() * 3 / 4;
    let mut out = Vec::with_capacity(out_len);
    let chunks = bytes.len() / 4;
    for i in 0..chunks {
        let a = DECODE[bytes[i * 4] as usize] as u32;
        let b = DECODE[bytes[i * 4 + 1] as usize] as u32;
        let c = DECODE[bytes[i * 4 + 2] as usize] as u32;
        let d = DECODE[bytes[i * 4 + 3] as usize] as u32;
        let triple = (a << 18) | (b << 12) | (c << 6) | d;
        out.push((triple >> 16) as u8);
        out.push((triple >> 8) as u8);
        out.push(triple as u8);
    }
    let rem = bytes.len() % 4;
    if rem == 2 {
        let a = DECODE[bytes[chunks * 4] as usize] as u32;
        let b = DECODE[bytes[chunks * 4 + 1] as usize] as u32;
        let triple = (a << 18) | (b << 12);
        out.push((triple >> 16) as u8);
    } else if rem == 3 {
        let a = DECODE[bytes[chunks * 4] as usize] as u32;
        let b = DECODE[bytes[chunks * 4 + 1] as usize] as u32;
        let c = DECODE[bytes[chunks * 4 + 2] as usize] as u32;
        let triple = (a << 18) | (b << 12) | (c << 6);
        out.push((triple >> 16) as u8);
        out.push((triple >> 8) as u8);
    }
    Ok(out)
}

fn get_pubkey_xy<'a>(signing_key: &SigningKey, x_buf: &'a mut [u8], y_buf: &'a mut [u8]) -> (&'a str, &'a str) {
    let verifying_key = signing_key.verifying_key();
    let point = verifying_key.to_encoded_point(false);
    let x_bytes = point.x().expect("x coordinate");
    let y_bytes = point.y().expect("y coordinate");
    let x = base64url_encode_str(x_bytes, x_buf);
    let y = base64url_encode_str(y_bytes, y_buf);
    (x, y)
}

/// Convert DER-encoded ECDSA signature to fixed-size r||s (32+32 bytes for P-256).
fn der_sig_to_fixed(der_sig: &DerSignature) -> [u8; 64] {
    // Parse DER: SEQUENCE { INTEGER r, INTEGER s }
    let bytes = der_sig.as_ref(); // raw DER bytes via AsRef<[u8]>
    let mut out = [0u8; 64];

    // DER: 0x30 <len> 0x02 <r_len> <r_bytes> 0x02 <s_len> <s_bytes>
    let mut pos = 2; // skip SEQUENCE tag + length

    // r
    assert_eq!(bytes[pos], 0x02);
    pos += 1;
    let r_len = bytes[pos] as usize;
    pos += 1;
    let r_bytes = &bytes[pos..pos + r_len];
    pos += r_len;

    // s
    assert_eq!(bytes[pos], 0x02);
    pos += 1;
    let s_len = bytes[pos] as usize;
    pos += 1;
    let s_bytes = &bytes[pos..pos + s_len];

    // Copy r (right-aligned, skip leading zero if present)
    if r_len > 32 {
        out[..32].copy_from_slice(&r_bytes[r_len - 32..]);
    } else {
        out[32 - r_len..32].copy_from_slice(r_bytes);
    }

    // Copy s (right-aligned, skip leading zero if present)
    if s_len > 32 {
        out[32..64].copy_from_slice(&s_bytes[s_len - 32..]);
    } else {
        out[32 + 32 - s_len..64].copy_from_slice(s_bytes);
    }

    out
}

/// Build JWS JSON (flattened serialization) into `out`.
fn build_jws(
    header_json: &str,
    payload_json: &str,
    account_key: &SigningKey,
    out: &mut FixedBuf,
) {
    out.clear();
    let b64 = sbuf!(b64);
    b64.clear();

    // base64url(header)
    let header_b64_start = b64.len;
    base64url_encode_append(header_json.as_bytes(), b64);
    let header_b64_end = b64.len;

    // "."
    b64.push_str(".");

    // base64url(payload)
    let payload_b64_start = b64.len;
    base64url_encode_append(payload_json.as_bytes(), b64);
    let payload_b64_end = b64.len;

    // Sign "header_b64.payload_b64"
    let signing_input = &b64.data[header_b64_start..payload_b64_end]; // includes the dot
    let der_sig: DerSignature = account_key.sign(signing_input);
    let fixed_sig = der_sig_to_fixed(&der_sig);

    let header_b64_str = unsafe {
        std::str::from_utf8_unchecked(&b64.data[header_b64_start..header_b64_end])
    };
    let payload_b64_str = unsafe {
        std::str::from_utf8_unchecked(&b64.data[payload_b64_start..payload_b64_end])
    };

    // base64url(signature) into scratch
    let scratch = sbuf!(scratch);
    scratch.clear();
    base64url_encode_append(&fixed_sig, scratch);
    let sig_b64_str = scratch.as_str();

    // Build JSON: {"protected":"...","payload":"...","signature":"..."}
    out.push_str(r#"{"protected":""#);
    out.push_str(header_b64_str);
    out.push_str(r#"","payload":""#);
    out.push_str(payload_b64_str);
    out.push_str(r#"","signature":""#);
    out.push_str(sig_b64_str);
    out.push_str(r#""}"#);
}

// ---------------------------------------------------------------------------
// CSR building
// ---------------------------------------------------------------------------
fn build_csr_der(distinguished_name: &str, cert_key: &SigningKey) -> Result<Vec<u8>, String> {
    use der::Encode;
    use x509_cert::builder::{Builder, RequestBuilder};
    use x509_cert::name::Name;

    let name: Name = distinguished_name
        .parse()
        .map_err(|e| format!("Failed to parse DN: {e}"))?;

    let builder = RequestBuilder::new(name, cert_key)
        .map_err(|e| format!("CSR builder: {e}"))?;

    let csr = builder
        .build::<DerSignature>()
        .map_err(|e| format!("CSR build: {e}"))?;

    csr.to_der().map_err(|e| format!("CSR to DER: {e}"))
}

// ---------------------------------------------------------------------------
// Windows certificate store
// ---------------------------------------------------------------------------
#[cfg(target_os = "windows")]
fn install_certificate(pem_chain: &str, cert_key: &SigningKey) -> Result<(), String> {
    use windows::Win32::Security::Cryptography::*;
    use windows::core::*;

    unsafe {
        // Open the Local Machine "MY" store
        let store = CertOpenStore(
            CERT_STORE_PROV_SYSTEM_W,
            CERT_QUERY_ENCODING_TYPE(0),
            None,
            CERT_SYSTEM_STORE_LOCAL_MACHINE,
            Some(w!("MY").as_ptr() as *const _),
        ).map_err(|e| format!("CertOpenStore: {e}"))?;

        // Find the first PEM certificate block
        let pem_start = pem_chain
            .find("-----BEGIN CERTIFICATE-----")
            .ok_or("No PEM certificate found")?;
        let pem_end = pem_chain[pem_start..]
            .find("-----END CERTIFICATE-----")
            .ok_or("No PEM end marker")?
            + pem_start
            + "-----END CERTIFICATE-----".len();

        let first_pem = &pem_chain[pem_start..pem_end];

        // Decode PEM to DER
        let b64_content: String = first_pem
            .lines()
            .filter(|l| !l.starts_with("-----"))
            .collect();
        let cert_der = base64_standard_decode(&b64_content)?;

        // Create a certificate context from DER
        let cert_ctx = CertCreateCertificateContext(
            X509_ASN_ENCODING.0 | PKCS_7_ASN_ENCODING.0,
            &cert_der,
        );

        if cert_ctx.is_null() {
            return Err("CertCreateCertificateContext failed".into());
        }

        // Import the private key - acquire a crypto provider
        let mut key_prov_info = CRYPT_KEY_PROV_INFO {
            pwszContainerName: PWSTR(w!("CertificateUpdaterKey").as_ptr() as *mut _),
            pwszProvName: PWSTR::null(),
            dwProvType: 0,
            dwFlags: CRYPT_MACHINE_KEYSET,
            cProvParam: 0,
            rgProvParam: std::ptr::null_mut(),
            dwKeySpec: 0,
        };

        // Use CNG (NCrypt) to import the key
        let mut nkey = NCRYPT_KEY_HANDLE::default();
        let mut provider = NCRYPT_PROV_HANDLE::default();

        let status = NCryptOpenStorageProvider(
            &mut provider,
            MS_KEY_STORAGE_PROVIDER,
            0,
        );
        if status.is_err() {
            CertFreeCertificateContext(Some(cert_ctx));
            CertCloseStore(store, 0);
            return Err(format!("NCryptOpenStorageProvider: {status:?}"));
        }

        // Delete any existing key with the same name (ignore errors)
        let _ = NCryptDeleteKey(nkey, 0);

        let key_name = w!("CertificateUpdaterKey");
        let status = NCryptCreatePersistedKey(
            provider,
            &mut nkey,
            BCRYPT_ECDSA_P256_ALGORITHM,
            key_name,
            AT_KEYEXCHANGE,
            NCRYPT_MACHINE_KEY_FLAG | NCRYPT_OVERWRITE_KEY_FLAG,
        );
        if status.is_err() {
            NCryptFreeObject(provider.0);
            CertFreeCertificateContext(Some(cert_ctx));
            CertCloseStore(store, 0);
            return Err(format!("NCryptCreatePersistedKey: {status:?}"));
        }

        // Build BCRYPT_ECCKEY_BLOB + raw key data
        let blob = build_ecc_private_blob(cert_key);

        let status = NCryptSetProperty(
            nkey,
            NCRYPT_EXPORT_POLICY_PROPERTY,
            &(NCRYPT_ALLOW_EXPORT_FLAG.0 as u32).to_le_bytes(),
            NCRYPT_PERSIST_FLAG,
        );
        if status.is_err() {
            NCryptFreeObject(nkey.0);
            NCryptFreeObject(provider.0);
            CertFreeCertificateContext(Some(cert_ctx));
            CertCloseStore(store, 0);
            return Err(format!("NCryptSetProperty export: {status:?}"));
        }

        let status = NCryptFinalizeKey(nkey, 0);
        if status.is_err() {
            NCryptFreeObject(nkey.0);
            NCryptFreeObject(provider.0);
            CertFreeCertificateContext(Some(cert_ctx));
            CertCloseStore(store, 0);
            return Err(format!("NCryptFinalizeKey: {status:?}"));
        }

        // Set the key provider info on the cert context
        key_prov_info.pwszProvName = PWSTR(MS_KEY_STORAGE_PROVIDER.as_ptr() as *mut _);

        CertSetCertificateContextProperty(
            cert_ctx,
            CERT_KEY_PROV_INFO_PROP_ID,
            0,
            Some(&key_prov_info as *const _ as *const _),
        ).map_err(|e| format!("CertSetCertificateContextProperty: {e}"))?;

        // Add to store
        CertAddCertificateContextToStore(
            store,
            cert_ctx,
            CERT_STORE_ADD_REPLACE_EXISTING,
            None,
        ).map_err(|e| format!("CertAddCertificateContextToStore: {e}"))?;

        // Cleanup
        NCryptFreeObject(nkey.0);
        NCryptFreeObject(provider.0);
        CertFreeCertificateContext(Some(cert_ctx));
        CertCloseStore(store, 0);
    }

    Ok(())
}

#[cfg(target_os = "windows")]
fn build_ecc_private_blob(key: &SigningKey) -> Vec<u8> {
    use p256::elliptic_curve::sec1::ToEncodedPoint;
    let verifying_key = key.verifying_key();
    let point = verifying_key.to_encoded_point(false);
    let x = point.x().expect("x");
    let y = point.y().expect("y");
    let d = key.to_bytes();

    // BCRYPT_ECCKEY_BLOB { Magic, cbKey } + x + y + d
    // Magic for ECDSA P-256 private: 0x32534345 = "ECS2"
    let key_len: u32 = 32;
    let mut blob = Vec::with_capacity(8 + 32 * 3);
    blob.extend_from_slice(&0x32534345u32.to_le_bytes()); // BCRYPT_ECDSA_PRIVATE_P256_MAGIC
    blob.extend_from_slice(&key_len.to_le_bytes());
    blob.extend_from_slice(x);
    blob.extend_from_slice(y);
    blob.extend_from_slice(&d);
    blob
}

#[cfg(not(target_os = "windows"))]
fn install_certificate(_pem_chain: &str, _cert_key: &SigningKey) -> Result<(), String> {
    eprintln!("Warning: certificate store installation is only supported on Windows");
    Ok(())
}

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------
#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = env::args().collect();
    if args.len() != 4 {
        eprintln!("Usage: certificate-updater [zoneId] [txtRecordName] [domainName]");
        eprintln!("Example: certificate-updater 5c71ae6d57153deda5047fdf15314ef9 _acme-challenge.smb.muks.dev smb.muks.dev");
        eprintln!("Example: certificate-updater 8140ffee8d03773ac44aa5b1fcdbd9cd _acme-challenge.sabharwals.net *.sabharwals.net");
        std::process::exit(-1);
    }

    let zone_id = &args[1];
    let txt_record_name = &args[2];
    let domain_name = &args[3];

    let account_key_b64 = env::var("LETSENCRYPT_ACCOUNT_PRIVATE_KEY")
        .map_err(|_| { eprintln!("[ERROR] LETSENCRYPT_ACCOUNT_PRIVATE_KEY environment variable is not set"); "env" })?;
    let cert_key_b64 = env::var("LETSENCRYPT_CERT_PRIVATE_KEY")
        .map_err(|_| { eprintln!("[ERROR] LETSENCRYPT_CERT_PRIVATE_KEY environment variable is not set"); "env" })?;
    let certs_dir = env::var("CERTS_DIR")
        .map_err(|_| { eprintln!("[ERROR] CERTS_DIR environment variable is not set"); "env" })?;
    let api_key = env::var("CLOUDFLARE_API_KEY")
        .map_err(|_| { eprintln!("[ERROR] CLOUDFLARE_API_KEY environment variable is not set"); "env" })?;

    let client = reqwest::Client::new();

    // --- Fetch ACME directory ---
    print!("Fetching directory ... ");
    std::io::stdout().flush()?;
    let resp_buf = sbuf!(response);
    http_get_string(&client, "https://acme-v02.api.letsencrypt.org/directory", resp_buf).await?;
    let dir_json = resp_buf.as_str();

    let new_account = json_find_string(dir_json, "newAccount").ok_or("missing newAccount")?;
    let new_order = json_find_string(dir_json, "newOrder").ok_or("missing newOrder")?;
    let new_nonce_url = json_find_string(dir_json, "newNonce").ok_or("missing newNonce")?;

    let directory = AcmeDirectory {
        new_account: new_account.to_owned(),
        new_order: new_order.to_owned(),
        new_nonce: new_nonce_url.to_owned(),
    };
    println!("Done.");

    // --- Parse account key ---
    let account_key = signing_key_from_base64(&account_key_b64)?;
    let mut x_raw = [0u8; 64];
    let mut y_raw = [0u8; 64];
    let (x, y) = get_pubkey_xy(&account_key, &mut x_raw, &mut y_raw);
    let x = x.to_owned();
    let y = y.to_owned();

    // --- Get nonce for new account ---
    print!("Fetching nonce for new account request ... ");
    std::io::stdout().flush()?;
    let nonce = http_head_nonce(&client, &directory.new_nonce).await?;
    println!("Done.");

    // --- Create/Fetch account ---
    print!("Creating/Fetching new account request ... ");
    std::io::stdout().flush()?;
    let account_kid;
    {
        let header = format!(
            r#"{{"alg":"ES256","jwk":{{"alg":"ES256","crv":"P-256","kty":"EC","use":"sig","x":"{x}","y":"{y}"}},"nonce":"{nonce}","url":"{}"}}"#,
            directory.new_account
        );
        let payload = r#"{"termsOfServiceAgreed":true,"contact":["mailto:certs@muks.dev"]}"#;
        let out = sbuf!(payload);
        build_jws(&header, payload, &account_key, out);
        let payload_str = out.as_str().to_owned();
        let resp_buf = sbuf!(response);
        account_kid = http_post_jose(&client, &directory.new_account, &payload_str, resp_buf).await?;
    }
    println!("Done.");

    // --- Get nonce for new order ---
    print!("Fetching nonce for new domain order ... ");
    std::io::stdout().flush()?;
    let mut nonce = http_head_nonce(&client, &directory.new_nonce).await?;
    println!("Done.");

    // --- Submit new order ---
    print!("Submitting new domain order ... ");
    std::io::stdout().flush()?;
    let order_url;
    let response_new_order;
    {
        let header = format!(
            r#"{{"alg":"ES256","kid":"{account_kid}","nonce":"{nonce}","url":"{}"}}"#,
            directory.new_order
        );
        let payload = format!(
            r#"{{"identifiers":[{{"type":"dns","value":"{domain_name}"}}],"profile":"tlsserver"}}"#
        );
        let out = sbuf!(payload);
        build_jws(&header, &payload, &account_key, out);
        let payload_str = out.as_str().to_owned();
        let resp_buf = sbuf!(response);
        let location = http_post_jose(&client, &directory.new_order, &payload_str, resp_buf).await?;
        order_url = location;
        response_new_order = resp_buf.as_str().to_owned();
    }
    println!("Done.");
    println!();
    println!("Order Url: {order_url}");

    // --- Extract finalize + authorization URLs ---
    let finalize_url = json_find_string(&response_new_order, "finalize")
        .ok_or("[ERROR] Failed to get finalize URL")?
        .to_owned();

    let auth_array = json_find_array(&response_new_order, "authorizations")
        .ok_or("[ERROR] Failed to get authorizations")?;
    let authorization_url = json_array_strings(auth_array)
        .next()
        .ok_or("[ERROR] No authorization URL found")?
        .to_owned();

    println!("Authorization Url: {authorization_url}");
    println!("Finalize Url: {finalize_url}");
    println!();

    // --- Fetch challenge info ---
    print!("Fetching challenge information ... ");
    std::io::stdout().flush()?;
    let resp_buf = sbuf!(response);
    http_get_string(&client, &authorization_url, resp_buf).await?;
    let response_authorization = resp_buf.as_str().to_owned();

    let (token, _status, challenge_url) = extract_challenge_info(&response_authorization)
        .ok_or_else(|| {
            eprintln!("[ERROR] Failed to get challenge information");
            eprintln!("[RESPONSE]");
            eprintln!("{response_authorization}");
            "challenge info"
        })?;
    let token = token.to_owned();
    let challenge_url = challenge_url.to_owned();
    println!("Done.");

    // --- Cloudflare: get record id ---
    let zone_api_url = format!("https://api.cloudflare.com/client/v4/zones/{zone_id}/dns_records");

    print!("Fetching Cloudflare zone record id ... ");
    std::io::stdout().flush()?;
    let resp_buf = sbuf!(response);
    http_get_with_auth(&client, &zone_api_url, &api_key, resp_buf).await?;
    let cf_json = resp_buf.as_str().to_owned();

    let record_id = find_cloudflare_record_id(&cf_json, txt_record_name)
        .ok_or("Record not found")?
        .to_owned();
    println!("Done.");

    // --- Cloudflare: patch record ---
    print!("Patching Cloudflare zone record ... ");
    std::io::stdout().flush()?;
    let txt_value = create_txt_record(&token, &x, &y);
    let patch_body = format!(
        r#"{{"type":"TXT","name":"{txt_record_name}","content":"{txt_value}"}}"#
    );
    http_patch_json(
        &client,
        &format!("{zone_api_url}/{record_id}"),
        &api_key,
        &patch_body,
    )
    .await?;
    println!("Done.");
    println!();

    // --- Wait for DNS propagation ---
    print!("Sleeping for 60 seconds to allow DNS propagation ... ");
    std::io::stdout().flush()?;
    tokio::time::sleep(std::time::Duration::from_secs(60)).await;
    println!("Done.");

    // --- Validate challenge ---
    print!("Generating nonce for challenge validation ... ");
    std::io::stdout().flush()?;
    nonce = http_head_nonce(&client, &directory.new_nonce).await?;
    println!("Done.");

    print!("Requesting challenge validation ... ");
    std::io::stdout().flush()?;
    {
        let header = format!(
            r#"{{"alg":"ES256","kid":"{account_kid}","nonce":"{nonce}","url":"{challenge_url}"}}"#
        );
        let payload = "{}";
        let out = sbuf!(payload);
        build_jws(&header, payload, &account_key, out);
        let payload_str = out.as_str().to_owned();
        let resp_buf = sbuf!(response);
        let _location = http_post_jose(&client, &challenge_url, &payload_str, resp_buf).await?;
    }
    println!("Done.");

    // --- Poll for validation ---
    let mut attempt = 1u32;
    loop {
        print!("Verifying challenge has been validated ... ");
        std::io::stdout().flush()?;
        let resp_buf = sbuf!(response);
        http_get_string(&client, &authorization_url, resp_buf).await?;
        let resp = resp_buf.as_str().to_owned();

        if let Some((_tok, status, _url)) = extract_challenge_info(&resp) {
            if status == "invalid" {
                println!("Failed.");
                eprintln!("[ERROR]");
                eprintln!("{resp}");
                std::process::exit(-7);
            }
            if status == "valid" {
                println!("Done.");
                break;
            }
            if status == "pending" {
                print!("Pending.");
                if attempt < 5 {
                    println!(" Retrying in 5 seconds ...");
                    attempt += 1;
                    tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                } else {
                    println!(" Retries Exhausted. Failed.");
                    std::process::exit(-8);
                }
            }
        }
    }

    // --- CSR ---
    print!("Fetching nonce for certificate signing request ... ");
    std::io::stdout().flush()?;
    nonce = http_head_nonce(&client, &directory.new_nonce).await?;
    println!("Done.");

    print!("Submitting certificate signing request ... ");
    std::io::stdout().flush()?;
    let cert_key = signing_key_from_base64(&cert_key_b64)?;
    let dn = format!("CN={domain_name},O=Personal,L=Redmond,ST=WA,C=US");
    let csr_der = build_csr_der(&dn, &cert_key)?;
    let mut csr_b64_buf = [0u8; 4096];
    let csr_b64 = base64url_encode_str(&csr_der, &mut csr_b64_buf);

    let order_url;
    let mut response_new_order;
    {
        let header = format!(
            r#"{{"alg":"ES256","kid":"{account_kid}","nonce":"{nonce}","url":"{finalize_url}"}}"#
        );
        let payload = format!(r#"{{"csr":"{csr_b64}"}}"#);
        let out = sbuf!(payload);
        build_jws(&header, &payload, &account_key, out);
        let payload_str = out.as_str().to_owned();
        let resp_buf = sbuf!(response);
        let loc = http_post_jose(&client, &finalize_url, &payload_str, resp_buf).await?;
        order_url = loc;
        response_new_order = resp_buf.as_str().to_owned();
    }
    println!("Done.");

    // --- Get certificate URL (poll if needed) ---
    let certificate_url;
    if let Some(url) = json_find_string(&response_new_order, "certificate") {
        certificate_url = url.to_owned();
    } else {
        let mut attempt = 1u32;
        loop {
            print!("Polling Attempt #{attempt} ... ");
            std::io::stdout().flush()?;
            let resp_buf = sbuf!(response);
            http_get_string(&client, &order_url, resp_buf).await?;
            response_new_order = resp_buf.as_str().to_owned();
            if let Some(url) = json_find_string(&response_new_order, "certificate") {
                certificate_url = url.to_owned();
                println!("Done.");
                break;
            }
            if attempt == 6 {
                eprintln!("[ERROR] Failed to get valid status information to proceed");
                eprintln!("[RESPONSE]");
                eprintln!("{response_new_order}");
                std::process::exit(-9);
            }
            attempt += 1;
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        }
    }

    // --- Fetch certificate ---
    print!("Fetching certificate ... ");
    std::io::stdout().flush()?;
    let resp_buf = sbuf!(response);
    http_get_string(&client, &certificate_url, resp_buf).await?;
    let certificate = resp_buf.as_str().to_owned();
    println!("Done.");

    println!("Certificate Url: {certificate_url}");
    println!("Certificate: {certificate}");

    // --- Install into Windows cert store ---
    install_certificate(&certificate, &cert_key)?;

    // --- Save PEM to file ---
    let safe_domain = domain_name.replace('*', "_");
    let pem_path = format!("{certs_dir}/{safe_domain}.pem");
    std::fs::write(&pem_path, certificate.as_bytes())?;

    Ok(())
}

// ---------------------------------------------------------------------------
// Helper functions mirroring C# logic
// ---------------------------------------------------------------------------

fn extract_challenge_info<'a>(json: &'a str) -> Option<(&'a str, &'a str, &'a str)> {
    let challenges_array = json_find_array(json, "challenges")?;
    for obj in json_array_objects(challenges_array) {
        let typ = json_find_string(obj, "type")?;
        if typ.eq_ignore_ascii_case("dns-01") {
            let token = json_find_string(obj, "token")?;
            let status = json_find_string(obj, "status")?;
            let url = json_find_string(obj, "url")?;
            return Some((token, status, url));
        }
    }
    None
}

fn find_cloudflare_record_id<'a>(json: &'a str, record_name: &str) -> Option<&'a str> {
    let result_array = json_find_array(json, "result")?;
    for obj in json_array_objects(result_array) {
        let name = json_find_string(obj, "name")?;
        if name.eq_ignore_ascii_case(record_name) {
            return json_find_string(obj, "id");
        }
    }
    None
}

fn create_txt_record(token: &str, x: &str, y: &str) -> String {
    // JWK thumbprint
    let jwk_json = format!(r#"{{"crv":"P-256","kty":"EC","x":"{x}","y":"{y}"}}"#);
    let jwk_thumbprint = Sha256::digest(jwk_json.as_bytes());

    let mut thumbprint_b64_buf = [0u8; 64];
    let thumbprint_b64 = base64url_encode_str(&jwk_thumbprint, &mut thumbprint_b64_buf);

    let key_auth = format!("{token}.{thumbprint_b64}");
    let hash = Sha256::digest(key_auth.as_bytes());

    let mut out_buf = [0u8; 64];
    let result = base64url_encode_str(&hash, &mut out_buf);
    result.to_owned()
}
