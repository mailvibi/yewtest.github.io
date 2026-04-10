use std::net::IpAddr;
use std::str::FromStr;

use der::asn1::{GeneralizedTime, Ia5String, Ia5StringRef, OctetString, UtcTime};
use der::pem::LineEnding;
use der::{DateTime, Decode, EncodePem};
use js_sys::Array;
use p256::ecdsa::{DerSignature, SigningKey};
use p256::pkcs8::EncodePrivateKey;
use rand_core::OsRng;
use spki::{EncodePublicKey, SubjectPublicKeyInfoOwned};
use time::{Date, Duration, Month, OffsetDateTime, PrimitiveDateTime};
use wasm_bindgen::JsCast;
use web_sys::{
    Blob, BlobPropertyBag, Event, HtmlAnchorElement, HtmlInputElement, InputEvent, KeyboardEvent,
    MouseEvent, Url,
};
use x509_cert::builder::{Builder, CertificateBuilder, Profile};
use x509_cert::ext::pkix::{name::GeneralName, SubjectAltName};
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::time::{Time, Validity};
use yew::prelude::*;

// ── Certificate generation ────────────────────────────────────────────────────

fn to_der_time(ts: i64) -> Result<Time, String> {
    let secs = ts.max(0) as u64;
    let dt = DateTime::from_unix_duration(core::time::Duration::from_secs(secs))
        .map_err(|e| e.to_string())?;
    // UtcTime covers 1950-2049; fall back to GeneralizedTime for other years
    if let Ok(utc) = UtcTime::from_date_time(dt) {
        Ok(Time::from(utc))
    } else {
        Ok(Time::from(GeneralizedTime::from_date_time(dt)))
    }
}

fn parse_date_str(s: &str) -> Result<OffsetDateTime, String> {
    let parts: Vec<&str> = s.splitn(3, '-').collect();
    if parts.len() != 3 {
        return Err("Expected YYYY-MM-DD".to_string());
    }
    let year: i32 = parts[0].parse().map_err(|_| "Invalid year".to_string())?;
    let month_n: u8 = parts[1].parse().map_err(|_| "Invalid month".to_string())?;
    let day: u8 = parts[2].parse().map_err(|_| "Invalid day".to_string())?;
    let month = Month::try_from(month_n).map_err(|_| "Month must be 1–12".to_string())?;
    let date = Date::from_calendar_date(year, month, day).map_err(|e| e.to_string())?;
    Ok(PrimitiveDateTime::new(date, time::Time::MIDNIGHT).assume_utc())
}

fn generate_certificate(
    cn: &str,
    sans: &[String],
    not_before: OffsetDateTime,
    not_after: OffsetDateTime,
) -> Result<(String, String), String> {
    // ECDSA P-256 key pair
    let signing_key = SigningKey::random(&mut OsRng);

    // SubjectPublicKeyInfo from the verifying key
    let pub_der = signing_key
        .verifying_key()
        .to_public_key_der()
        .map_err(|e| e.to_string())?;
    let spki = SubjectPublicKeyInfoOwned::from_der(pub_der.as_bytes())
        .map_err(|e| e.to_string())?;

    // Distinguished name (RFC 4514 format)
    let name_str = if cn.is_empty() {
        "CN=Unknown".to_string()
    } else {
        // Escape RFC 4514 special characters in the value
        let escaped = cn
            .replace('\\', "\\\\")
            .replace('+', "\\+")
            .replace(',', "\\,")
            .replace(';', "\\;")
            .replace('<', "\\<")
            .replace('>', "\\>")
            .replace('=', "\\=")
            .replace('#', "\\#");
        format!("CN={escaped}")
    };
    let subject: Name = name_str.parse().map_err(|e| format!("Invalid CN: {e}"))?;

    // Validity period
    let validity = Validity {
        not_before: to_der_time(not_before.unix_timestamp())?,
        not_after: to_der_time(not_after.unix_timestamp())?,
    };

    // Random 20-byte serial number (positive integer)
    let mut serial_bytes = [0u8; 20];
    getrandom::getrandom(&mut serial_bytes).map_err(|e| e.to_string())?;
    serial_bytes[0] &= 0x7f; // clear high bit → ensure positive
    let serial = SerialNumber::new(&serial_bytes).map_err(|e| e.to_string())?;

    // Certificate builder (self-signed: issuer == subject)
    let mut builder = CertificateBuilder::new(
        Profile::Leaf {
            issuer: subject.clone(),
            enable_key_agreement: false,
            enable_key_encipherment: true,
        },
        serial,
        validity,
        subject,
        spki,
        &signing_key,
    )
    .map_err(|e| e.to_string())?;

    // Subject Alternative Names extension
    if !sans.is_empty() {
        let mut gns: Vec<GeneralName> = Vec::new();
        for s in sans {
            if let Ok(ip) = IpAddr::from_str(s) {
                let bytes: Vec<u8> = match ip {
                    IpAddr::V4(v4) => v4.octets().into(),
                    IpAddr::V6(v6) => v6.octets().into(),
                };
                let os = OctetString::new(bytes).map_err(|e| e.to_string())?;
                gns.push(GeneralName::IpAddress(os));
            } else {
                let ia5 = Ia5String::from(
                    Ia5StringRef::new(s.as_str()).map_err(|e| e.to_string())?,
                );
                gns.push(GeneralName::DnsName(ia5));
            }
        }
        builder
            .add_extension(&SubjectAltName(gns))
            .map_err(|e| e.to_string())?;
    }

    // Sign and produce PEM outputs
    let cert = builder
        .build::<DerSignature>()
        .map_err(|e| e.to_string())?;

    let cert_pem = cert.to_pem(LineEnding::LF).map_err(|e| e.to_string())?;
    let key_pem = signing_key
        .to_pkcs8_pem(pkcs8::LineEnding::LF)
        .map_err(|e| e.to_string())?
        .to_string();

    Ok((cert_pem, key_pem))
}

// ── File download ─────────────────────────────────────────────────────────────

fn trigger_download(content: &str, filename: &str) {
    let window = web_sys::window().unwrap();
    let document = window.document().unwrap();

    let array = Array::new();
    array.push(&wasm_bindgen::JsValue::from_str(content));
    let opts = BlobPropertyBag::new();
    opts.set_type("application/x-pem-file");
    let blob = Blob::new_with_str_sequence_and_options(&array, &opts).unwrap();
    let url = Url::create_object_url_with_blob(&blob).unwrap();

    let anchor: HtmlAnchorElement = document.create_element("a").unwrap().dyn_into().unwrap();
    anchor.set_href(&url);
    anchor.set_download(filename);

    let body = document.body().unwrap();
    body.append_child(&anchor).unwrap();
    anchor.click();
    body.remove_child(&anchor).unwrap();

    Url::revoke_object_url(&url).unwrap();
}

// ── Component ─────────────────────────────────────────────────────────────────

#[function_component]
fn App() -> Html {
    let cn = use_state(String::new);
    let san_input = use_state(String::new);
    let sans = use_state(Vec::<String>::new);
    let use_relative = use_state(|| true); // true = relative days, false = absolute date
    let expiry_days = use_state(|| "365".to_string());
    let expiry_date = use_state(String::new);
    let prefix = use_state(|| "mycert".to_string());
    let cert_pem = use_state(|| Option::<String>::None);
    let key_pem = use_state(|| Option::<String>::None);
    let error = use_state(|| Option::<String>::None);

    // ── CN ────────────────────────────────────────────
    let on_cn = {
        let cn = cn.clone();
        Callback::from(move |e: InputEvent| {
            let input: HtmlInputElement = e.target_unchecked_into();
            cn.set(input.value());
        })
    };

    // ── SAN input ─────────────────────────────────────
    let on_san_input = {
        let san_input = san_input.clone();
        Callback::from(move |e: InputEvent| {
            let input: HtmlInputElement = e.target_unchecked_into();
            san_input.set(input.value());
        })
    };

    let push_san_btn = {
        let san_input = san_input.clone();
        let sans = sans.clone();
        Callback::from(move |_: MouseEvent| {
            let val = san_input.trim().to_string();
            if !val.is_empty() {
                let mut v = (*sans).clone();
                if !v.contains(&val) {
                    v.push(val);
                    sans.set(v);
                }
                san_input.set(String::new());
            }
        })
    };

    let push_san_key = {
        let san_input = san_input.clone();
        let sans = sans.clone();
        Callback::from(move |e: KeyboardEvent| {
            if e.key() == "Enter" {
                let val = san_input.trim().to_string();
                if !val.is_empty() {
                    let mut v = (*sans).clone();
                    if !v.contains(&val) {
                        v.push(val);
                        sans.set(v);
                    }
                    san_input.set(String::new());
                }
            }
        })
    };

    // ── Expiry mode ───────────────────────────────────
    let on_use_relative = {
        let use_relative = use_relative.clone();
        Callback::from(move |_: MouseEvent| use_relative.set(true))
    };
    let on_use_absolute = {
        let use_relative = use_relative.clone();
        Callback::from(move |_: MouseEvent| use_relative.set(false))
    };
    let on_days = {
        let expiry_days = expiry_days.clone();
        Callback::from(move |e: InputEvent| {
            let input: HtmlInputElement = e.target_unchecked_into();
            expiry_days.set(input.value());
        })
    };
    let on_date = {
        let expiry_date = expiry_date.clone();
        Callback::from(move |e: Event| {
            let input: HtmlInputElement = e.target_unchecked_into();
            expiry_date.set(input.value());
        })
    };

    // ── Prefix ────────────────────────────────────────
    let on_prefix = {
        let prefix = prefix.clone();
        Callback::from(move |e: InputEvent| {
            let input: HtmlInputElement = e.target_unchecked_into();
            prefix.set(input.value());
        })
    };

    // ── Generate ──────────────────────────────────────
    let on_generate = {
        let cn = cn.clone();
        let sans = sans.clone();
        let use_relative = use_relative.clone();
        let expiry_days = expiry_days.clone();
        let expiry_date = expiry_date.clone();
        let prefix = prefix.clone();
        let cert_pem = cert_pem.clone();
        let key_pem = key_pem.clone();
        let error = error.clone();

        Callback::from(move |_: MouseEvent| {
            error.set(None);
            cert_pem.set(None);
            key_pem.set(None);

            if (*cn).is_empty() && (*sans).is_empty() {
                error.set(Some(
                    "Enter at least a Common Name or one Subject Alternative Name.".to_string(),
                ));
                return;
            }
            if (*prefix).is_empty() {
                error.set(Some("File name prefix must not be empty.".to_string()));
                return;
            }

            let now = OffsetDateTime::now_utc();

            let (not_before, not_after) = if *use_relative {
                match (*expiry_days).trim().parse::<i64>() {
                    Err(_) => {
                        error.set(Some(
                            "Days must be an integer, e.g. 365 or -30.".to_string(),
                        ));
                        return;
                    }
                    Ok(days) => {
                        let not_after = now + Duration::days(days);
                        // For an already-expired cert (negative days), set not_before
                        // one year before not_after so the cert had a plausible lifetime.
                        let not_before = if days < 0 {
                            not_after - Duration::days(365)
                        } else {
                            now - Duration::days(1)
                        };
                        (not_before, not_after)
                    }
                }
            } else {
                match parse_date_str((*expiry_date).trim()) {
                    Err(e) => {
                        error.set(Some(format!("Invalid expiry date: {e}")));
                        return;
                    }
                    Ok(not_after) => (now - Duration::days(1), not_after),
                }
            };

            match generate_certificate(&*cn, &*sans, not_before, not_after) {
                Ok((cert, key)) => {
                    cert_pem.set(Some(cert));
                    key_pem.set(Some(key));
                }
                Err(e) => error.set(Some(format!("Certificate generation failed: {e}"))),
            }
        })
    };

    // ── Downloads ─────────────────────────────────────
    let on_download_cert = {
        let cert_pem = cert_pem.clone();
        let prefix = prefix.clone();
        Callback::from(move |_: MouseEvent| {
            if let Some(pem) = &*cert_pem {
                trigger_download(pem, &format!("{}_certificate.pem", *prefix));
            }
        })
    };
    let on_download_key = {
        let key_pem = key_pem.clone();
        let prefix = prefix.clone();
        Callback::from(move |_: MouseEvent| {
            if let Some(pem) = &*key_pem {
                trigger_download(pem, &format!("{}_privatekey.pem", *prefix));
            }
        })
    };

    // ── Render ────────────────────────────────────────
    let is_relative = *use_relative;
    let has_result = cert_pem.is_some();
    let pfx = (*prefix).clone();

    html! {
        <div class="container">
            <h1>{"Self-Signed Certificate Generator"}</h1>

            // ── Common Name ──────────────────────────
            <div class="form-group">
                <label for="cn">{"Common Name (CN)"}</label>
                <input id="cn" type="text" class="input-field"
                    value={(*cn).clone()}
                    oninput={on_cn}
                    placeholder="e.g. example.com" />
            </div>

            // ── SANs ─────────────────────────────────
            <div class="form-group">
                <label>{"Subject Alternative Names"}</label>
                <div class="san-row">
                    <input type="text" class="input-field"
                        value={(*san_input).clone()}
                        oninput={on_san_input}
                        onkeydown={push_san_key}
                        placeholder="DNS name or IP address — Enter or click Add" />
                    <button class="btn-secondary" onclick={push_san_btn}>{"Add"}</button>
                </div>
                if !(*sans).is_empty() {
                    <ul class="san-list">
                        { for (*sans).iter().enumerate().map(|(i, s)| {
                            let sans2 = sans.clone();
                            let rm = Callback::from(move |_: MouseEvent| {
                                let mut v = (*sans2).clone();
                                v.remove(i);
                                sans2.set(v);
                            });
                            html! {
                                <li key={s.clone()}>
                                    <span class="mono">{s}</span>
                                    <button class="btn-remove" onclick={rm}>{"✕"}</button>
                                </li>
                            }
                        }) }
                    </ul>
                }
            </div>

            // ── Expiry ───────────────────────────────
            <div class="form-group">
                <label>{"Expiry"}</label>
                <div class="radio-group">
                    <label class="radio-label">
                        <input type="radio" name="expiry_mode"
                            checked={is_relative}
                            onclick={on_use_relative} />
                        <span>{"Days from now:"}</span>
                        <input type="number" class="input-short"
                            value={(*expiry_days).clone()}
                            oninput={on_days}
                            disabled={!is_relative} />
                        <span class="hint-inline">{"(negative = already expired)"}</span>
                    </label>
                    <label class="radio-label">
                        <input type="radio" name="expiry_mode"
                            checked={!is_relative}
                            onclick={on_use_absolute} />
                        <span>{"Absolute date:"}</span>
                        <input type="date" class="input-date"
                            value={(*expiry_date).clone()}
                            onchange={on_date}
                            disabled={is_relative} />
                    </label>
                </div>
            </div>

            // ── File prefix ──────────────────────────
            <div class="form-group">
                <label for="prefix">{"File Name Prefix"}</label>
                <input id="prefix" type="text" class="input-field"
                    value={pfx.clone()}
                    oninput={on_prefix}
                    placeholder="mycert" />
                <p class="hint mono">
                    {format!("{pfx}_certificate.pem  ·  {pfx}_privatekey.pem")}
                </p>
            </div>

            <button class="btn-primary" onclick={on_generate}>
                {"Generate Certificate"}
            </button>

            if let Some(e) = &*error {
                <div class="alert-error">{e}</div>
            }

            if has_result {
                <div class="result-box">
                    <p class="result-title">{"Certificate ready — click to download"}</p>
                    <button class="btn-download" onclick={on_download_cert}>
                        {format!("⬇  {pfx}_certificate.pem")}
                    </button>
                    <button class="btn-download" onclick={on_download_key}>
                        {format!("⬇  {pfx}_privatekey.pem")}
                    </button>
                </div>
            }
        </div>
    }
}

fn main() {
    yew::Renderer::<App>::new().render();
}
