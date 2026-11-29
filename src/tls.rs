//! O-RAN WG11 Mutual TLS 1.3 transport (`RFC 7589`) + Outbound NETCONF Call Home (`RFC 8071`)
//! with X.509 / SPIFFE SVID `cert-to-name` identity extraction (`ETSI GR ZSM 020`, `#6`).

use crate::datastore::DatastoreEngine;
use crate::framing::{encode_frame, try_decode_frame, FramingMode};
use crate::nacm::ClientIdentity;
use crate::rpc::{
    build_replay_complete_xml, build_server_hello, client_hello_supports_base11,
    handle_rpc_full,
};
use crate::yang_push::{FrameSender, SessionYangPushRegistry};
use anyhow::{Context, Result};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::RootCertStore;
use std::fs::File;
use std::io::BufReader;
use std::path::Path;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{broadcast, Mutex};
use tokio::task::AbortHandle;
use tokio_rustls::TlsAcceptor;
use x509_parser::extensions::GeneralName;
use x509_parser::prelude::{FromDer, X509Certificate};

/// Build a mutual-TLS 1.3 `TlsAcceptor` requiring valid client X.509 certificates signed by `client_ca_pem`.
pub fn build_mtls_acceptor_from_pem(
    server_cert_pem: &[u8],
    server_key_pem: &[u8],
    client_ca_pem: &[u8],
) -> Result<TlsAcceptor> {
    let mut cert_reader = BufReader::new(server_cert_pem);
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<std::result::Result<Vec<_>, _>>()
        .context("Failed to parse server certificate PEM")?;

    let mut key_reader = BufReader::new(server_key_pem);
    let key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut key_reader)
        .context("Failed to parse server private key PEM")?
        .ok_or_else(|| anyhow::anyhow!("No private key found in server key PEM"))?;

    let mut ca_reader = BufReader::new(client_ca_pem);
    let ca_certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut ca_reader)
        .collect::<std::result::Result<Vec<_>, _>>()
        .context("Failed to parse client CA PEM")?;

    let mut roots = RootCertStore::empty();
    for ca in ca_certs {
        roots
            .add(ca)
            .map_err(|e| anyhow::anyhow!("Failed to add client CA root: {e}"))?;
    }

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let client_verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .build()
        .map_err(|e| anyhow::anyhow!("Failed to build mTLS WebPkiClientVerifier: {e}"))?;

    let mut server_cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| anyhow::anyhow!("TLS 1.3 protocol config error: {e}"))?
        .with_client_cert_verifier(client_verifier)
        .with_single_cert(certs, key)
        .map_err(|e| anyhow::anyhow!("Invalid server TLS cert/key pair: {e}"))?;
    server_cfg.alpn_protocols = vec![b"netconf".to_vec()];

    Ok(TlsAcceptor::from(Arc::new(server_cfg)))
}

pub fn build_mtls_acceptor_from_files(
    cert_path: &Path,
    key_path: &Path,
    client_ca_path: &Path,
) -> Result<TlsAcceptor> {
    let cert_pem = std::fs::read(cert_path)?;
    let key_pem = std::fs::read(key_path)?;
    let ca_pem = std::fs::read(client_ca_path)?;
    // Ensure files are readable early
    let _ = File::open(cert_path)?;
    build_mtls_acceptor_from_pem(&cert_pem, &key_pem, &ca_pem)
}

/// Extract `ClientIdentity` (`username`, `spiffe_id`, `cert_cn`) from a verified peer X.509 certificate
/// per RFC 7589 §7 (`cert-to-name`) and ETSI GR ZSM 020 SPIFFE workload SVID rules.
pub fn extract_identity_from_peer_certs(
    certs: &[CertificateDer<'_>],
    peer_ip: Option<String>,
    call_home: bool,
) -> Result<ClientIdentity> {
    let leaf = certs
        .first()
        .ok_or_else(|| anyhow::anyhow!("Peer presented no client certificate in mTLS handshake"))?;
    let (_, x509) = X509Certificate::from_der(leaf.as_ref())
        .map_err(|e| anyhow::anyhow!("Failed to parse peer X.509 DER certificate: {e}"))?;

    let mut spiffe_id: Option<String> = None;
    let mut san_fallback: Option<String> = None;

    if let Ok(Some(san_ext)) = x509.subject_alternative_name() {
        for gn in &san_ext.value.general_names {
            match gn {
                GeneralName::URI(uri) => {
                    if uri.starts_with("spiffe://") {
                        spiffe_id = Some((*uri).to_string());
                    } else if san_fallback.is_none() {
                        san_fallback = Some((*uri).to_string());
                    }
                }
                GeneralName::RFC822Name(mail) if san_fallback.is_none() => {
                    san_fallback = Some((*mail).to_string());
                }
                GeneralName::DNSName(dns) if san_fallback.is_none() => {
                    san_fallback = Some((*dns).to_string());
                }
                _ => {}
            }
        }
    }

    let cert_cn = x509
        .subject()
        .iter_common_name()
        .next()
        .and_then(|cn| cn.as_str().ok())
        .map(|s| s.to_string());

    // Prefer short workload SA name or CN when SPIFFE SVID is present, while preserving full spiffe_id for NACM
    let username = if let Some(ref cn) = cert_cn {
        cn.clone()
    } else if let Some(ref sp) = spiffe_id {
        sp.rsplit('/').next().unwrap_or(sp).to_string()
    } else if let Some(fb) = san_fallback {
        fb
    } else {
        anyhow::bail!("Peer X.509 certificate contains neither Subject CN nor SAN identity");
    };

    Ok(ClientIdentity::mtls(
        username,
        spiffe_id,
        cert_cn,
        peer_ip,
        call_home,
    ))
}

/// Run an RFC 7589 NETCONF over Mutual TLS 1.3 listener (default IANA port 6513).
pub async fn run_tls_server(
    listen_addr: &str,
    acceptor: TlsAcceptor,
    engine: DatastoreEngine,
) -> Result<()> {
    let listener = TcpListener::bind(listen_addr).await?;
    run_tls_server_on_listener(listener, acceptor, engine).await
}

pub async fn run_tls_server_on_listener(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    engine: DatastoreEngine,
) -> Result<()> {
    loop {
        let (tcp, peer_addr) = listener.accept().await?;
        let acc = acceptor.clone();
        let eng = engine.clone();
        let peer_ip = Some(peer_addr.ip().to_string());
        tokio::spawn(async move {
            match acc.accept(tcp).await {
                Ok(tls_stream) => {
                    let (_, server_conn) = tls_stream.get_ref();
                    let certs = server_conn.peer_certificates().unwrap_or(&[]);
                    match extract_identity_from_peer_certs(certs, peer_ip, false) {
                        Ok(identity) => {
                            let _ = serve_netconf_tls_session(tls_stream, identity, eng).await;
                        }
                        Err(err) => {
                            tracing::warn!(error = %err, "Rejected mTLS client identity");
                        }
                    }
                }
                Err(err) => {
                    tracing::warn!(error = %err, "mTLS handshake failed");
                }
            }
        });
    }
}

/// Run an outbound RFC 8071 §3.2 NETCONF Call Home over TLS 1.3 session:
/// initiates outbound TCP to `controller_addr` (SMO / NMS, IANA port 4335) across NAT/firewalls,
/// then performs the **TLS server** handshake authenticating the SMO's client X.509/SPIFFE cert!
pub async fn run_call_home_once(
    controller_addr: &str,
    acceptor: TlsAcceptor,
    engine: DatastoreEngine,
) -> Result<()> {
    let tcp = TcpStream::connect(controller_addr).await?;
    let peer_ip = tcp.peer_addr().ok().map(|a| a.ip().to_string());
    let tls_stream = acceptor.accept(tcp).await?;
    let (_, server_conn) = tls_stream.get_ref();
    let certs = server_conn.peer_certificates().unwrap_or(&[]);
    let identity = extract_identity_from_peer_certs(certs, peer_ip, true)?;
    serve_netconf_tls_session(tls_stream, identity, engine).await
}

pub async fn serve_netconf_tls_session<S>(
    stream: S,
    identity: ClientIdentity,
    engine: DatastoreEngine,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut reader, writer) = tokio::io::split(stream);
    let writer = Arc::new(Mutex::new(writer));

    let sid = engine.allocate_session_id().await?;
    let hello = build_server_hello(sid);
    {
        let mut w = writer.lock().await;
        w.write_all(&encode_frame(&hello, FramingMode::Base10)).await?;
        w.flush().await?;
    }

    let mut hello_received = false;
    let mut framing = FramingMode::Base10;
    let mut rx_buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let mut rfc5277_abort: Option<AbortHandle> = None;
    let mut yang_push_subs = SessionYangPushRegistry::new();

    let cleanup = |rfc5277_abort: &mut Option<AbortHandle>,
                   yp: &mut SessionYangPushRegistry,
                   eng: &DatastoreEngine,
                   sid: u64| {
        if let Some(ab) = rfc5277_abort.take() {
            ab.abort();
        }
        yp.abort_all();
        let eng_clone = eng.clone();
        tokio::spawn(async move {
            let _ = eng_clone.on_session_closed(sid).await;
        });
    };

    loop {
        let n = match reader.read(&mut tmp).await {
            Ok(0) | Err(_) => {
                cleanup(&mut rfc5277_abort, &mut yang_push_subs, &engine, sid);
                break;
            }
            Ok(n) => n,
        };
        rx_buf.extend_from_slice(&tmp[..n]);

        loop {
            let decode_mode = if !hello_received {
                FramingMode::Base10
            } else {
                framing
            };
            let Some(msg) = try_decode_frame(&mut rx_buf, decode_mode)? else {
                break;
            };

            if !hello_received {
                hello_received = true;
                if client_hello_supports_base11(&msg) {
                    framing = FramingMode::Base11;
                }
                continue;
            }

            let writer_for_yp = writer.clone();
            let mode_for_yp = framing;
            let frame_sender: FrameSender = Arc::new(move |xml: String| {
                let w = writer_for_yp.clone();
                Box::pin(async move {
                    let bytes = encode_frame(&xml, mode_for_yp);
                    let mut guard = w.lock().await;
                    if guard.write_all(&bytes).await.is_err() {
                        return Err(());
                    }
                    guard.flush().await.map_err(|_| ())
                })
            });

            let outcome = handle_rpc_full(
                &msg,
                &engine,
                &identity,
                sid,
                rfc5277_abort.is_some(),
                Some((&mut yang_push_subs, frame_sender)),
            )
            .await;

            {
                let mut w = writer.lock().await;
                w.write_all(&encode_frame(&outcome.reply_xml, framing)).await?;
                for imm in &outcome.immediate_notifications {
                    w.write_all(&encode_frame(imm, framing)).await?;
                }
                w.flush().await?;
            }

            if let Some(sub) = outcome.subscription {
                {
                    let mut w = writer.lock().await;
                    for ev in sub.replayed {
                        w.write_all(&encode_frame(&ev.to_notification_xml(), framing))
                            .await?;
                    }
                    if sub.replay_requested {
                        w.write_all(&encode_frame(&build_replay_complete_xml(), framing))
                            .await?;
                    }
                    w.flush().await?;
                }

                let w_live = writer.clone();
                let mode = framing;
                let eng = engine.clone();
                let ident = identity.clone();
                let mut live_rx = sub.live_rx;
                let mut last_sent_seq = sub.watermark_seq;
                let jh = tokio::spawn(async move {
                    loop {
                        match live_rx.recv().await {
                            Ok(ev) => {
                                if ev.seq <= last_sent_seq {
                                    continue;
                                }
                                if !eng.notification_permitted_for(&ident, &ev) {
                                    continue;
                                }
                                let bytes = encode_frame(&ev.to_notification_xml(), mode);
                                let mut g = w_live.lock().await;
                                if g.write_all(&bytes).await.is_err() || g.flush().await.is_err() {
                                    break;
                                }
                                last_sent_seq = ev.seq;
                            }
                            Err(broadcast::error::RecvError::Lagged(_)) => {
                                let missed = eng.notifications_after_seq(last_sent_seq).await;
                                for ev in missed {
                                    if ev.seq <= last_sent_seq {
                                        continue;
                                    }
                                    if !eng.notification_permitted_for(&ident, &ev) {
                                        last_sent_seq = ev.seq;
                                        continue;
                                    }
                                    let bytes = encode_frame(&ev.to_notification_xml(), mode);
                                    let mut g = w_live.lock().await;
                                    if g.write_all(&bytes).await.is_err() || g.flush().await.is_err() {
                                        return;
                                    }
                                    last_sent_seq = ev.seq;
                                }
                            }
                            Err(broadcast::error::RecvError::Closed) => break,
                        }
                    }
                });
                rfc5277_abort = Some(jh.abort_handle());
            }

            if outcome.close_after {
                cleanup(&mut rfc5277_abort, &mut yang_push_subs, &engine, sid);
                let mut w = writer.lock().await;
                let _ = w.shutdown().await;
                return Ok(());
            }
        }
    }
    Ok(())
}
