//! A loopback TLS 1.3 exchange with fresh, in-memory demo identities.
use q_periapt_rustls::standard::{MutualTlsClient, MutualTlsServer};
use rustls::{
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
    CommonState, NamedGroup, RootCertStore, StreamOwned,
};
use std::{
    error::Error,
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    time::Duration,
};

type Result<T> = std::result::Result<T, Box<dyn Error + Send + Sync>>;

fn identity(name: &str) -> Result<(CertificateDer<'static>, PrivateKeyDer<'static>)> {
    let cert = rcgen::generate_simple_self_signed(vec![name.to_owned()])?;
    Ok((
        cert.cert.der().clone(),
        PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
    ))
}

fn trust(cert: CertificateDer<'static>) -> Result<RootCertStore> {
    let mut roots = RootCertStore::empty();
    roots.add(cert)?;
    Ok(roots)
}

fn bounded(socket: TcpStream) -> Result<TcpStream> {
    socket.set_read_timeout(Some(Duration::from_secs(5)))?;
    socket.set_write_timeout(Some(Duration::from_secs(5)))?;
    Ok(socket)
}

fn check_peer(state: &CommonState, expected: &CertificateDer<'_>) -> Result<()> {
    if state.protocol_version() != Some(rustls::ProtocolVersion::TLSv1_3)
        || state.negotiated_key_exchange_group().map(|g| g.name())
            != Some(NamedGroup::X25519MLKEM768)
        || state.peer_certificates().and_then(|certs| certs.first()) != Some(expected)
    {
        return Err("unexpected TLS version, group or peer identity".into());
    }
    Ok(())
}

fn main() -> Result<()> {
    let (alice, akey) = identity("client.test")?;
    let (bob, bkey) = identity("localhost")?;
    let client = MutualTlsClient::new(trust(bob.clone())?, vec![alice.clone()], akey)?;
    let server = MutualTlsServer::new(trust(alice.clone())?, vec![bob.clone()], bkey)?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let socket = bounded(TcpStream::connect_timeout(
        &listener.local_addr()?,
        Duration::from_secs(5),
    )?)?;
    let peer = std::thread::spawn(move || -> Result<()> {
        let mut stream = StreamOwned::new(server.accept()?, bounded(listener.accept()?.0)?);
        let mut request = [0; 4];
        stream.read_exact(&mut request)?;
        check_peer(&stream.conn, &alice)?;
        if request != *b"ping" {
            return Err("unexpected client payload".into());
        }
        stream.write_all(b"pong")?;
        stream.flush()?;
        Ok(())
    });
    let mut stream = StreamOwned::new(client.connect("localhost".try_into()?)?, socket);
    stream.write_all(b"ping")?;
    stream.flush()?;
    let mut reply = [0; 4];
    stream.read_exact(&mut reply)?;
    check_peer(&stream.conn, &bob)?;
    if reply != *b"pong" {
        return Err("unexpected server payload".into());
    }
    peer.join().map_err(|_| "server thread failed")??;
    println!("TLS 1.3 / X25519MLKEM768: both peers authenticated and exchanged ping/pong");
    Ok(())
}
