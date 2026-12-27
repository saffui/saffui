//! Keys a client publishes, read by the reader of the product over TLS: a
//! read goes on apart from the request that began it, and what it read
//! serves the next. A read ahead holds up no request.

use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use crypto::adapters::open_provider;
use crypto::adapters::sign::JoseSigner;
use crypto::adapters::tls::OpensslTransport;
use outbound::document::HttpsDocumentReader;
use outbound::egress::{Egress, EgressTransports};
use saffui_core::app::App;
use saffui_core::clients::assertion::ASSERTION_TYPE;
use saffui_core::clients::{AssertionAlgorithm, ClientAuthMethod};
use saffui_core::oidc::errors::OAuthError;
use saffui_core::oidc::token::{TokenRequest, grant_token};
use saffui_core::ports::crypto::{GeneratedSigningKey, SignatureAlgorithm, Signer};
use saffui_core::settings::AddressRange;
use saffui_core::testkit::fixtures::{create_realm, create_service_client};
use saffui_core::testkit::memory::MemoryStorage;
use serde_json::json;

use crate::support::jws::write_input;
use crate::support::receiver::{answer_document, certify_loopback, start_receiver};

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "checks the timed journey in one fixture"
)]
async fn keys_read_for_a_request_that_gave_up_serve_the_next_and_are_read_again_ahead_of_none() {
    let (server, authority) = certify_loopback();
    let signer = JoseSigner::new(open_provider().expect("a provider"));
    let make = async || {
        let key = signer.generate_key(SignatureAlgorithm::Es256, Box::new(()));
        key.await.expect("a key")
    };
    let (key, turned) = (make().await, make().await);
    let keys = |key: &GeneratedSigningKey| json!({ "keys": [key.public_jwk] }).to_string();
    let (release, released) = mpsc::channel::<String>();
    let released = Mutex::new(released);
    let (address, asked) = start_receiver(server, move |_, stream| {
        // What the test sends, once it saw the keys asked for.
        if let Ok(keys) = released.lock().expect("the release").recv() {
            answer_document(stream, "application/json", &keys);
        }
    });
    let (app, storage, clock) = MemoryStorage::wire_with_clock();
    let mut settings = app.settings.clone();
    settings.egress.permit = vec![AddressRange::parse("127.0.0.1/32").expect("a range")];
    let trust = |roots: &[Vec<u8>]| Arc::new(OpensslTransport::trusting(roots, true).expect("TLS"));
    let transports = EgressTransports {
        public: trust(&[]),
        opened: trust(&[authority.write_der()]),
    };
    let egress = Egress::new(
        settings.egress.clone(),
        settings.public_origin.clone(),
        transports,
    );
    let app = App {
        features: saffui_core::features::Features::default(),
        settings,
        signer: Arc::new(signer),
        documents: Arc::new(HttpsDocumentReader::new(egress)),
        ..app
    };
    let scope = create_realm(&app, "acme").await;
    create_service_client(&app, scope, "published", &[]).await;
    storage.rewrite_client("published", |client| {
        client.auth_method = ClientAuthMethod::PrivateKeyJwt;
        client.jwks_uri = Some(format!("https://{address}/jwks"));
        client.auth_signing_alg = AssertionAlgorithm::parse("ES256");
    });
    let sign = |key: &GeneratedSigningKey, jti: &str| {
        let claims = json!({
            "iss": "published",
            "sub": "published",
            "aud": "https://id.example.test/realms/acme",
            "jti": jti,
            "exp": app.now().unix_timestamp() + 60,
        });
        let input = write_input(&json!({ "alg": "ES256", "kid": key.key_id }), &claims);
        let signature = app
            .signer
            .sign(key.algorithm, &key.private_key, input.as_bytes())
            .expect("a signature");
        format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature))
    };
    let ask = async |assertion: &str| {
        let request = TokenRequest {
            grant_type: Some("client_credentials"),
            client_assertion_type: Some(ASSERTION_TYPE),
            client_assertion: Some(assertion),
            ..TokenRequest::default()
        };
        grant_token(&app, "acme", request).await
    };
    // Asked again while the keys are read, ten seconds at most.
    let ask_once_read = async |assertion: &str| {
        let mut granted = ask(assertion).await;
        for _ in 0..1_000 {
            let reading = OAuthError::TemporarilyUnavailable;
            if !matches!(&granted, Err(refused) if refused.error == reading) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
            granted = ask(assertion).await;
        }
        granted.map(|_| ())
    };
    let hear = |asked: mpsc::Receiver<_>| {
        tokio::task::spawn_blocking(move || {
            let heard = asked.recv_timeout(Duration::from_secs(20));
            heard.map(|_| asked).expect("the keys asked for")
        })
    };

    let first = sign(&key, "a-1");
    // The first request gives up once its keys are asked for.
    let asked = tokio::select! {
        answered = ask(&first) => panic!("answered while its keys were held: {:?}", answered.map(|_| ())),
        heard = hear(asked) => heard.expect("a thread"),
    };
    release.send(keys(&key)).expect("the receiver");
    let granted = ask_once_read(&sign(&key, "a-2")).await;
    assert!(granted.is_ok(), "{granted:?}");
    assert_eq!(asked.try_iter().count(), 0, "read once, for both");

    // In its last thirty seconds, the set serves while it is read again.
    clock.advance(Duration::from_secs(271));
    let ahead = ask(&sign(&key, "a-3")).await.map(|_| ());
    assert!(ahead.is_ok(), "{ahead:?}");
    let asked = hear(asked).await.expect("a thread");
    release.send(keys(&turned)).expect("the receiver");
    let granted = ask_once_read(&sign(&turned, "a-4")).await;
    assert!(granted.is_ok(), "the set read ahead serves: {granted:?}");
    assert_eq!(asked.try_iter().count(), 0, "read ahead once");
}
